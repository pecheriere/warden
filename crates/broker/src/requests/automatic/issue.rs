//! Authorizing and storing automatic GitHub decisions. Upstream verification is
//! outside the database transaction. The rule and grant are rechecked at commit.

use sqlx::{Row as _, SqliteConnection};
use warden_broker_proto::github_token::GrantScope;
use warden_broker_proto::{
    AgentName, AutomaticApproval, CreateRequest, CreatedResponse, GithubTokenAccess, GrantAccess,
    GrantView, Id, Window, fingerprint,
};

use super::{Rule, eligible, enrolled_key, require_installation};
use crate::audit::AuditEvent;
use crate::github_app;
use crate::policy::GithubTokenPolicy;
use crate::requests::github_permissions::{self, StoredPermissions, extras_slot, full_set};
use crate::requests::github_scope::{Resolution, resolution_event, resolution_of};
use crate::requests::transition::detached;
use crate::requests::{
    RequestError, Requests, begin, github_extras_of, github_permissions_of, limits,
    note_if_not_applied, record, stored_view,
};

struct Candidate {
    rule: Rule,
    policy: GithubTokenPolicy,
    resolution: Resolution,
    scope: GrantScope,
}

struct Submission<'a> {
    request: &'a CreateRequest,
    permissions: &'a StoredPermissions,
    slot: &'a str,
}

struct Decision {
    response: CreatedResponse,
    grant: GrantView,
    window: Window,
}

impl Decision {
    fn reused(&self) -> bool {
        self.response.automatic == Some(AutomaticApproval::Reused)
    }
}

#[derive(PartialEq, Eq)]
enum Live {
    Vacant,
    Equivalent(GrantView),
    NeedsReview,
}

impl Requests {
    pub(in crate::requests) async fn automatic_request(
        &self,
        agent: &AgentName,
        key: &str,
        request: &CreateRequest,
        access: &GithubTokenAccess,
        permissions: &StoredPermissions,
        slot: &str,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let [repo] = access.repositories.as_slice() else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT * FROM current_automatic_rules
             WHERE agent = ? AND repository = ? AND extras = ? AND state = 'enabled'",
        )
        .bind(agent.as_str())
        .bind(repo.as_str())
        .bind(extras_slot(access.extra_permissions.as_ref()))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let rule = Rule::from_row(&row)?;
        let snapshot = &rule.scope;
        if snapshot.agent != *agent
            || !snapshot.repository.name.matches(repo)
            || snapshot.extras != access.extra_permissions
        {
            return Err(RequestError::Corrupt(
                "automatic rule does not match its index".to_owned(),
            ));
        }
        if snapshot.key_fingerprint != key || self.pending_in_slot(slot).await?.is_some() {
            return Ok(None);
        }
        let now = self.clock.now();
        if snapshot.window_at(request.window, now).is_none() {
            return Ok(None);
        }
        if snapshot.cap > Window::H1
            || !eligible(&snapshot.permissions)
            || snapshot.extras.as_ref().is_some_and(|set| !eligible(set))
        {
            return Err(RequestError::Corrupt(
                "automatic rule scope is ineligible".to_owned(),
            ));
        }
        if snapshot.permissions != permissions.full {
            self.mark_rule_for_review(rule).await?;
            return Ok(None);
        }
        self.reserve_automatic_check(agent).await?;
        let app = self.backend.github_app().await?;
        let policy = app.policy();
        if snapshot.app_digest != policy.destination_digest() || checks_changed(snapshot, &app) {
            self.mark_rule_for_review(rule).await?;
            return Ok(None);
        }
        let resolution = resolution_of(
            github_app::resolve(&self.github, &app, &access.repositories, now).await,
            None,
        )?;
        let Some(scope) = resolution.scope().filter(|scope| matches!(scope.list(), [verified] if
            verified.id == snapshot.repository.id && verified.name.matches(&snapshot.repository.name)))
        else {
            self.mark_rule_for_review(rule).await?;
            return Ok(None);
        };
        match require_installation(self, &app, &permissions.full, now).await {
            Ok(()) => {}
            Err(RequestError::Rejected(_)) => {
                self.mark_rule_for_review(rule).await?;
                return Ok(None);
            }
            Err(other) => return Err(other),
        }
        let candidate = Candidate {
            rule,
            policy,
            resolution,
            scope,
        };
        let (this, request, permissions, slot) = (
            self.clone(),
            request.clone(),
            permissions.clone(),
            slot.to_owned(),
        );
        detached(async move {
            let submission = Submission {
                request: &request,
                permissions: &permissions,
                slot: &slot,
            };
            this.issue_automatic(&submission, &candidate).await
        })
        .await
    }

    async fn issue_automatic(
        &self,
        submission: &Submission<'_>,
        candidate: &Candidate,
    ) -> Result<Option<CreatedResponse>, RequestError> {
        let _change = self.recorded_change.lock().await;
        let at = self.clock.now();
        let (live, window) = {
            let mut conn = self.pool.acquire().await?;
            let Some(window) = current(&mut conn, submission, candidate, at).await? else {
                return Ok(None);
            };
            let live = candidate.live(&mut conn, at).await?;
            (live, window)
        };
        let snapshot = &candidate.rule.scope;
        let requested = submission.request;
        let duration = i64::try_from(window.secs())
            .map_err(|_| RequestError::Internal("grant window out of range"))?;
        let grant = match &live {
            Live::Equivalent(grant) => grant.clone(),
            Live::NeedsReview => return Ok(None),
            Live::Vacant => GrantView {
                grant_id: Id::random(),
                not_before: at,
                not_after: at
                    .checked_add(duration)
                    .ok_or(RequestError::Internal("grant end out of range"))?,
                access: GrantAccess::GithubToken(candidate.policy.grant(
                    candidate.scope.clone(),
                    snapshot.permissions.clone(),
                    snapshot.extras.clone(),
                )),
            },
        };
        let reused = matches!(live, Live::Equivalent(_));
        let id = Id::random();
        let fp = fingerprint(&snapshot.agent, requested);
        let granted = grant_window(&grant)?;
        let transition = format!("automatic approval of request {id}");
        let events = vec![
            AuditEvent::RequestCreated {
                id: id.clone(),
                agent: snapshot.agent.clone(),
                fingerprint: fp.clone(),
                summary: format!(
                    "GitHub {} for {}: {}",
                    snapshot.repository.name, requested.window, requested.goal
                ),
                session: requested.session.as_ref().map(ToString::to_string),
            },
            resolution_event(&id, &candidate.resolution),
            AuditEvent::AutomaticallyApproved {
                id: id.clone(),
                grant_id: grant.grant_id.clone(),
                rule_id: candidate.rule.id.clone(),
                revision: candidate.rule.revision,
                requested_secs: requested.window.secs(),
                granted_secs: granted.secs(),
                permissions: snapshot.permissions.to_string(),
                reused,
            },
        ];
        record(&self.audit, events, &transition).await?;
        let applied = async {
            let mut tx = begin(&self.pool).await?;
            let now = self.clock.now();
            if current(&mut tx, submission, candidate, now)
                .await?
                .is_none()
                || now < at
                || grant.not_after <= now
                || candidate.live(&mut tx, now).await? != live
            {
                return Err(RequestError::Contended);
            }
            limits::check(&mut tx, &self.limits, &snapshot.agent, submission.slot, now).await?;
            let decision = Decision {
                response: CreatedResponse {
                    id,
                    fingerprint: fp,
                    created: Some(!reused),
                    automatic: Some(if reused {
                        AutomaticApproval::Reused
                    } else {
                        AutomaticApproval::Granted
                    }),
                },
                grant,
                window: granted,
            };
            store_decision(&mut tx, submission, candidate, &decision, now).await?;
            tx.commit().await?;
            Ok(decision.response)
        }
        .await;
        note_if_not_applied(&self.audit, &applied, &transition).await;
        applied.map(Some)
    }
}

fn grant_window(grant: &GrantView) -> Result<Window, RequestError> {
    grant
        .not_after
        .checked_sub(grant.not_before)
        .and_then(|secs| Window::from_secs(secs).ok())
        .ok_or_else(|| RequestError::Corrupt("automatic grant duration is invalid".to_owned()))
}

async fn store_decision(
    conn: &mut SqliteConnection,
    submission: &Submission<'_>,
    candidate: &Candidate,
    decision: &Decision,
    now: i64,
) -> Result<(), RequestError> {
    let id = &decision.response.id;
    let agent = &candidate.rule.scope.agent;
    let grant = &decision.grant;
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
            status, created_at, expires_at, decided_at)
         VALUES (?, ?, ?, ?, ?, ?, 'approved', ?, ?, ?)",
    )
    .bind(id.as_str())
    .bind(agent.as_str())
    .bind(decision.response.fingerprint.as_str())
    .bind(submission.slot)
    .bind(serde_json::to_string(submission.request)?)
    .bind(format!("automatic:{}", id.as_str()))
    .bind(now)
    .bind(grant.not_after)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO github_repositories (request_id, resolution) VALUES (?, ?)")
        .bind(id.as_str())
        .bind(serde_json::to_string(&candidate.resolution)?)
        .execute(&mut *conn)
        .await?;
    github_permissions::store(conn, id, submission.permissions).await?;
    if !decision.reused() {
        let duration = i64::try_from(decision.window.secs())
            .map_err(|_| RequestError::Internal("grant window out of range"))?;
        sqlx::query(
            "INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(grant.grant_id.as_str())
        .bind(id.as_str())
        .bind(agent.as_str())
        .bind(duration)
        .bind(grant.not_before)
        .bind(grant.not_after)
        .bind(serde_json::to_string(grant)?)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query(
        "INSERT INTO automatic_decisions (request_id, rule_id, revision, grant_id, reused)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(id.as_str())
    .bind(candidate.rule.id.as_str())
    .bind(candidate.rule.revision)
    .bind(grant.grant_id.as_str())
    .bind(decision.reused())
    .execute(conn)
    .await?;
    Ok(())
}

fn checks_changed(snapshot: &super::RuleScope, app: &crate::policy::GithubAppKey) -> bool {
    snapshot
        .extras
        .as_ref()
        .is_some_and(|set| github_permissions::check_extras(set, app.permissions()).is_err())
        || full_set(&app.permissions().default, snapshot.extras.as_ref()).full
            != snapshot.permissions
}

async fn current(
    conn: &mut SqliteConnection,
    submission: &Submission<'_>,
    candidate: &Candidate,
    now: i64,
) -> Result<Option<Window>, RequestError> {
    let snapshot = &candidate.rule.scope;
    let still_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM automatic_rules WHERE id = ? AND generation = ? AND state = 'enabled')
         AND NOT EXISTS(SELECT 1 FROM requests WHERE dedupe_key = ? AND status = 'pending')",
    )
    .bind(candidate.rule.id.as_str())
    .bind(candidate.rule.generation)
    .bind(submission.slot)
    .fetch_one(&mut *conn)
    .await?;
    if !still_enabled
        || enrolled_key(conn, &snapshot.agent).await?.as_ref() != Some(&snapshot.key_fingerprint)
    {
        return Ok(None);
    }
    Ok(snapshot.window_at(submission.request.window, now))
}

impl Candidate {
    async fn live(&self, conn: &mut SqliteConnection, now: i64) -> Result<Live, RequestError> {
        let snapshot = &self.rule.scope;
        let rows = sqlx::query(
            "SELECT view FROM grants WHERE agent = ? AND revoked_at IS NULL AND not_after > ?
             AND json_extract(view, '$.access.kind') = 'github_token'",
        )
        .bind(snapshot.agent.as_str())
        .bind(now)
        .fetch_all(conn)
        .await?;
        let mut answer = Live::Vacant;
        for row in rows {
            let view: String = row.try_get("view")?;
            let view = stored_view(&view)?;
            let GrantAccess::GithubToken(grant) = &view.access else {
                return Err(RequestError::Corrupt(
                    "GitHub grant changed kind".to_owned(),
                ));
            };
            if !grant.repositories.overlaps(&self.scope) {
                continue;
            }
            if grant.repositories.is_legacy() {
                return Ok(Live::NeedsReview);
            }
            if github_extras_of(grant)? != snapshot.extras {
                continue;
            }
            if answer != Live::Vacant
                || grant.repositories != self.scope
                || github_permissions_of(grant)? != snapshot.permissions
                || grant.digest != snapshot.app_digest
            {
                return Ok(Live::NeedsReview);
            }
            answer = Live::Equivalent(view);
        }
        Ok(answer)
    }
}
