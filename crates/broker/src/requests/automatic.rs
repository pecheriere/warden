//! Owner-authorized GitHub approval rules. The durable versions record what
//! the owner saw. Only the current enabled version may authorize a request.

use serde::{Deserialize, Serialize};
use sqlx::{Row as _, SqliteConnection};
use warden_broker_proto::github_permissions::{Level, PermissionSet};
use warden_broker_proto::github_token::{GrantRepository, MAX_REPOSITORIES};
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{AgentName, Id, Window};

use super::github_permissions::{check_extras, extras_slot, full_set, not_allowed_text};
use super::github_scope::{Resolution, resolution_of};
use super::revocation::commit_with_entries;
use super::transition::detached;
use super::{
    AuditOutcome, RequestError, Requests, begin, note_if_not_applied, parse, record, sha256_hex,
};
use crate::{audit::AuditEvent, github_app};

mod issue;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleInput {
    pub agent: AgentName,
    pub repositories: Vec<RepoName>,
    pub extras: Option<PermissionSet>,
    pub cap: Window,
    pub expires_at: Option<i64>,
    pub replace: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleScope {
    pub agent: AgentName,
    pub key_fingerprint: String,
    pub repository: GrantRepository,
    pub app_digest: String,
    pub permissions: PermissionSet,
    pub extras: Option<PermissionSet>,
    pub cap: Window,
    pub expires_at: Option<i64>,
}

impl RuleScope {
    fn window_at(&self, asked: Window, now: i64) -> Option<Window> {
        let requested = i64::try_from(asked.min(self.cap).secs()).ok()?;
        let remaining = self
            .expires_at
            .map_or(requested, |end| end.saturating_sub(now));
        Window::from_secs(requested.min(remaining) / 60 * 60).ok()
    }

    fn validate(&self, now: i64) -> Result<(), RequestError> {
        if self.cap > Window::H1 || self.window_at(self.cap, now).is_none() {
            return Err(refused(
                "choose a cap up to one hour and an end date in the future",
            ));
        }
        if !eligible(&self.permissions) || self.extras.as_ref().is_some_and(|set| !eligible(set)) {
            return Err(refused("those GitHub permissions need individual approval"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RulePlan {
    pub scopes: Vec<RuleScope>,
    replacement: Option<Replacement>,
}

#[cfg(test)]
pub(crate) fn page_fixture() -> (Rule, RulePlan) {
    let scope = RuleScope {
        agent: "build-agent".parse().unwrap(),
        key_fingerprint: "SHA256:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLLMMMNNNOOO".to_owned(),
        repository: GrantRepository {
            name: "example-owner/example-repo".parse().unwrap(),
            id: 1001,
        },
        app_digest: "1".repeat(64),
        permissions: PermissionSet::parse("contents:write,pull_requests:write,checks:read")
            .unwrap(),
        extras: Some(PermissionSet::parse("checks:read").unwrap()),
        cap: Window::M15,
        expires_at: None,
    };
    let plan = RulePlan {
        scopes: vec![scope.clone()],
        replacement: None,
    };
    let rule = Rule {
        id: "3".repeat(32).parse().unwrap(),
        revision: 1,
        scope,
        state: "enabled".to_owned(),
        generation: 1,
    };
    (rule, plan)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Replacement {
    id: Id,
    generation: i64,
    revision: i64,
}

impl RulePlan {
    pub(crate) fn digest(&self) -> Result<String, RequestError> {
        Ok(sha256_hex(&serde_json::to_string(self)?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub id: Id,
    pub revision: i64,
    pub scope: RuleScope,
    pub state: String,
    generation: i64,
}

impl Rule {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self, RequestError> {
        let scope: String = row.try_get("scope")?;
        Ok(Self {
            id: parse(row, "id")?,
            revision: row.try_get("revision")?,
            scope: serde_json::from_str(&scope)?,
            state: row.try_get("state")?,
            generation: row.try_get("generation")?,
        })
    }
}

fn refused(message: &str) -> RequestError {
    RequestError::Rejected(message.to_owned())
}

pub(crate) fn eligible(set: &PermissionSet) -> bool {
    set.iter().all(|permission| match permission.name() {
        "contents" | "issues" | "pull_requests" => true,
        "metadata" | "checks" | "actions" => permission.level() == Level::Read,
        _ => false,
    })
}

async fn enrolled_key(
    conn: &mut SqliteConnection,
    agent: &AgentName,
) -> Result<Option<String>, RequestError> {
    Ok(sqlx::query_scalar(
        "SELECT key_fingerprint FROM agent_identities
         WHERE name = ? AND auth_kind IN ('ssh-key','device') AND revoked_at IS NULL",
    )
    .bind(agent.as_str())
    .fetch_optional(conn)
    .await?)
}

impl Requests {
    pub(crate) async fn automatic_grant_key_matches(
        &self,
        grant: &Id,
        agent: &AgentName,
        presented: Option<&str>,
    ) -> Result<bool, RequestError> {
        let row = sqlx::query(
            "SELECT v.scope, a.key_fingerprint AS enrolled, g.revoked_at
             FROM automatic_decisions d JOIN grants g ON g.id = d.grant_id
             JOIN agent_identities a ON a.name = g.agent
             LEFT JOIN automatic_rule_versions v ON v.rule_id = d.rule_id AND v.revision = d.revision
             WHERE d.grant_id = ? AND d.reused = 0",
        )
        .bind(grant.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(true) };
        let stored: String = row.try_get("scope")?;
        let scope: RuleScope = serde_json::from_str(&stored)?;
        let enrolled: Option<String> = row.try_get("enrolled")?;
        let revoked_at: Option<i64> = row.try_get("revoked_at")?;
        Ok(revoked_at.is_none()
            && scope.agent == *agent
            && presented == Some(scope.key_fingerprint.as_str())
            && enrolled.as_ref() == Some(&scope.key_fingerprint))
    }

    pub(crate) async fn automatic_rules(&self) -> Result<Vec<Rule>, RequestError> {
        sqlx::query(
            "SELECT * FROM current_automatic_rules WHERE state != 'deleted'
             ORDER BY agent, repository, extras",
        )
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(Rule::from_row)
        .collect()
    }

    pub(crate) async fn automatic_rule(&self, id: &Id) -> Result<Rule, RequestError> {
        let row = sqlx::query(
            "SELECT * FROM current_automatic_rules WHERE id = ? AND state != 'deleted'",
        )
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        Rule::from_row(&row)
    }

    pub(crate) async fn automatic_version(
        &self,
        id: &Id,
        revision: i64,
    ) -> Result<RuleScope, RequestError> {
        let scope: String = sqlx::query_scalar(
            "SELECT scope FROM automatic_rule_versions WHERE rule_id = ? AND revision = ?",
        )
        .bind(id.as_str())
        .bind(revision)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(RequestError::NotFound)?;
        Ok(serde_json::from_str(&scope)?)
    }

    pub(crate) async fn prepare_rule(&self, input: &RuleInput) -> Result<RulePlan, RequestError> {
        if input.repositories.is_empty() || input.repositories.len() > MAX_REPOSITORIES {
            return Err(refused("choose one to ten GitHub repositories"));
        }
        let replacement = if let Some(id) = &input.replace {
            if input.repositories.len() != 1 {
                return Err(refused("edit one rule at a time"));
            }
            let existing = self.automatic_rule(id).await?;
            Some(Replacement {
                id: existing.id,
                generation: existing.generation,
                revision: existing.revision,
            })
        } else {
            None
        };
        let key_fingerprint = enrolled_key(&mut *self.pool.acquire().await?, &input.agent)
            .await?
            .ok_or_else(|| refused("choose an active key-signed agent or enrolled device"))?;
        let now = self.clock.now();
        let app = self.backend.github_app().await?;
        let extras = input.extras.clone().filter(|set| !set.is_only_metadata());
        if let Some(extras) = &extras {
            check_extras(extras, app.permissions())
                .map_err(|extra| refused(&not_allowed_text(&extra, app.permissions())))?;
        }
        let permissions = full_set(&app.permissions().default, extras.as_ref()).full;
        let app_digest = app.policy().destination_digest();
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, &input.repositories, now).await,
            None,
        )?;
        let Resolution::Resolved(repositories) = resolution else {
            return Err(refused(
                "the GitHub App cannot reach every repository selected",
            ));
        };
        let scopes: Vec<_> = repositories
            .into_iter()
            .map(|repo| RuleScope {
                agent: input.agent.clone(),
                key_fingerprint: key_fingerprint.clone(),
                repository: GrantRepository {
                    id: repo.id,
                    name: repo.name,
                },
                app_digest: app_digest.clone(),
                permissions: permissions.clone(),
                extras: extras.clone(),
                cap: input.cap,
                expires_at: input.expires_at,
            })
            .collect();
        let mut ids = std::collections::HashSet::new();
        for scope in &scopes {
            scope.validate(now)?;
            if !ids.insert(scope.repository.id) {
                return Err(refused("select each repository once"));
            }
        }
        require_installation(self, &app, &permissions, now).await?;
        let mut conn = self.pool.acquire().await?;
        let plan = RulePlan {
            scopes,
            replacement,
        };
        check_plan(&mut conn, &plan, now).await?;
        Ok(plan)
    }

    pub(crate) async fn enable_automatic_rules(
        &self,
        plan: RulePlan,
        passkey_id: String,
    ) -> Result<(), RequestError> {
        let this = self.clone();
        detached(async move { this.enable_rules_now(&plan, &passkey_id).await }).await
    }

    async fn enable_rules_now(
        &self,
        plan: &RulePlan,
        passkey_id: &str,
    ) -> Result<(), RequestError> {
        let _change = self.recorded_change.lock().await;
        let prepared = PreparedRules::new(plan, passkey_id)?;
        let transition = "enabling automatic approval rules";
        record(&self.audit, prepared.events().collect(), transition).await?;
        let applied: Result<Vec<Id>, RequestError> = async {
            let mut tx = begin(&self.pool).await?;
            let now = self.clock.now();
            check_plan(&mut tx, plan, now).await?;
            let mut revocations = Vec::new();
            let affected = match &plan.replacement {
                Some(previous) => {
                    end_rule_grants(&mut tx, &previous.id, now, &mut revocations).await?
                }
                None => Vec::new(),
            };
            prepared.store(&mut tx, now).await?;
            commit_with_entries(tx, revocations, now).await?;
            Ok(affected)
        }
        .await;
        note_if_not_applied(&self.audit, &applied, transition).await;
        for request in applied? {
            self.bus.publish(&request);
        }
        self.settle_entries().await;
        Ok(())
    }

    pub(crate) async fn stop_automatic_rule(
        &self,
        id: Id,
        deleted: bool,
    ) -> Result<AuditOutcome, RequestError> {
        let this = self.clone();
        let state = if deleted { "deleted" } else { "paused" };
        detached(async move { this.stop_rule_now(&id, state, None).await }).await
    }

    async fn stop_rule_now(
        &self,
        id: &Id,
        state: &'static str,
        generation: Option<i64>,
    ) -> Result<AuditOutcome, RequestError> {
        let mut tx = begin(&self.pool).await?;
        let now = self.clock.now();
        let revision = sqlx::query_scalar(
            "UPDATE automatic_rules SET state = ?, generation = generation + 1
             WHERE id = ? AND state != 'deleted'
               AND (?3 IS NULL OR (generation = ?3 AND state = 'enabled'))
             RETURNING revision",
        )
        .bind(state)
        .bind(id.as_str())
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(RequestError::NotFound)?;
        let mut events = vec![AuditEvent::AutomaticRuleStopped {
            rule_id: id.clone(),
            revision,
            deleted: state == "deleted",
            needs_review: state == "needs_review",
        }];
        let affected = end_rule_grants(&mut tx, id, now, &mut events).await?;
        commit_with_entries(tx, events, now).await?;
        for request in affected {
            self.bus.publish(&request);
        }
        let outcome = self.settle_entries().await;
        if outcome == AuditOutcome::Missing {
            self.tell_owner_unaudited(format!("Stopping automatic approval rule {id}"));
        }
        Ok(outcome)
    }

    async fn mark_rule_for_review(&self, rule: Rule) -> Result<(), RequestError> {
        let this = self.clone();
        let applied = detached(async move {
            this.stop_rule_now(&rule.id, "needs_review", Some(rule.generation))
                .await
        })
        .await;
        match applied {
            Ok(_) | Err(RequestError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

async fn require_installation(
    requests: &Requests,
    app: &crate::policy::GithubAppKey,
    permissions: &PermissionSet,
    now: i64,
) -> Result<(), RequestError> {
    let held = github_app::installation_permissions(&requests.github, app, now)
        .await
        .map_err(|_| RequestError::GithubUnavailable)?;
    if held.missing(permissions).is_empty() {
        Ok(())
    } else {
        Err(refused(
            "the GitHub App installation does not hold the permissions reviewed",
        ))
    }
}

async fn check_plan(
    conn: &mut SqliteConnection,
    plan: &RulePlan,
    now: i64,
) -> Result<(), RequestError> {
    if let Some(prior) = &plan.replacement {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
             WHERE id = ? AND generation = ? AND state != 'deleted')",
        )
        .bind(prior.id.as_str())
        .bind(prior.generation)
        .fetch_one(&mut *conn)
        .await?;
        if !exists {
            return Err(RequestError::AlreadyDecided);
        }
    }
    for scope in &plan.scopes {
        scope.validate(now)?;
        if enrolled_key(conn, &scope.agent).await?.as_ref() != Some(&scope.key_fingerprint) {
            return Err(RequestError::AgentRevoked);
        }
        let other: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM automatic_rules
             WHERE agent = ? AND repository = ? AND extras = ? AND state != 'deleted'
             AND id != ?)",
        )
        .bind(scope.agent.as_str())
        .bind(scope.repository.name.as_str())
        .bind(extras_slot(scope.extras.as_ref()))
        .bind(
            plan.replacement
                .as_ref()
                .map_or("", |prior| prior.id.as_str()),
        )
        .fetch_one(&mut *conn)
        .await?;
        if other {
            return Err(refused(
                "a rule already covers that agent, repository and set of extras",
            ));
        }
    }
    Ok(())
}

struct RuleWrite {
    event: AuditEvent,
    id: Id,
    revision: i64,
    scope: String,
}

pub(super) struct PreparedRules<'a> {
    plan: &'a RulePlan,
    writes: Vec<RuleWrite>,
    passkey_id: &'a str,
}

impl<'a> PreparedRules<'a> {
    pub(super) fn new(plan: &'a RulePlan, passkey_id: &'a str) -> Result<Self, RequestError> {
        Ok(Self {
            plan,
            writes: prepare_writes(plan, passkey_id)?,
            passkey_id,
        })
    }

    pub(super) fn events(&self) -> impl Iterator<Item = AuditEvent> + '_ {
        self.writes.iter().map(|write| write.event.clone())
    }

    pub(super) async fn store(
        &self,
        conn: &mut SqliteConnection,
        now: i64,
    ) -> Result<(), RequestError> {
        check_plan(conn, self.plan, now).await?;
        store_versions(conn, self.plan, &self.writes, self.passkey_id, now).await
    }
}

fn prepare_writes(plan: &RulePlan, passkey_id: &str) -> Result<Vec<RuleWrite>, RequestError> {
    plan.scopes
        .iter()
        .map(|scope| {
            let (id, revision) = match &plan.replacement {
                Some(previous) => (
                    previous.id.clone(),
                    previous
                        .revision
                        .checked_add(1)
                        .ok_or(RequestError::Internal("automatic rule revision exhausted"))?,
                ),
                None => (Id::random(), 1),
            };
            let scope = serde_json::to_string(scope)?;
            let event = AuditEvent::AutomaticRuleEnabled {
                rule_id: id.clone(),
                revision,
                passkey_id: passkey_id.to_owned(),
                scope: scope.clone(),
            };
            Ok(RuleWrite {
                event,
                id,
                revision,
                scope,
            })
        })
        .collect()
}

async fn store_versions(
    conn: &mut SqliteConnection,
    plan: &RulePlan,
    prepared: &[RuleWrite],
    passkey_id: &str,
    now: i64,
) -> Result<(), RequestError> {
    for (scope, write) in plan.scopes.iter().zip(prepared) {
        let extras = extras_slot(scope.extras.as_ref());
        sqlx::query(
            "INSERT INTO automatic_rules (id, agent, repository, extras, revision, generation, state)
             VALUES (?, ?, ?, ?, ?, 1, 'enabled')
             ON CONFLICT(id) DO UPDATE SET agent = excluded.agent, repository = excluded.repository,
                extras = excluded.extras, revision = excluded.revision,
                generation = automatic_rules.generation + 1, state = 'enabled'",
        )
        .bind(write.id.as_str())
        .bind(scope.agent.as_str())
        .bind(scope.repository.name.as_str())
        .bind(extras)
        .bind(write.revision)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(write.id.as_str())
        .bind(write.revision)
        .bind(&write.scope)
        .bind(passkey_id)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

async fn end_rule_grants(
    conn: &mut SqliteConnection,
    id: &Id,
    now: i64,
    events: &mut Vec<AuditEvent>,
) -> Result<Vec<Id>, RequestError> {
    let rows = sqlx::query(
        "UPDATE grants SET revoked_at = ?, revoked_by = 'automatic approval rule stopped'
         WHERE revoked_at IS NULL AND not_after > ?
         AND id IN (SELECT grant_id FROM automatic_decisions WHERE rule_id = ? AND reused = 0)
         RETURNING id, request_id",
    )
    .bind(now)
    .bind(now)
    .bind(id.as_str())
    .fetch_all(&mut *conn)
    .await?;
    let mut affected = Vec::new();
    for row in rows {
        let request: Id = parse(&row, "request_id")?;
        sqlx::query("UPDATE requests SET status = 'revoked' WHERE id = ? AND status = 'approved'")
            .bind(request.as_str())
            .execute(&mut *conn)
            .await?;
        events.push(AuditEvent::GrantRevoked {
            grant_id: parse(&row, "id")?,
            by: "automatic approval rule stopped".to_owned(),
        });
        affected.push(request);
    }
    Ok(affected)
}
