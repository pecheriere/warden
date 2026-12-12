//! The owner reviews exact permissions before a passkey enables a rule.

use maud::{Markup, html};
use warden_broker_proto::{Id, Window};

use super::{Nav, layout, utc_parts, window_words};
use crate::agents::AgentInfo;
use crate::requests::PendingView;
use crate::requests::automatic::{Rule, RulePlan, RuleScope};

pub(in crate::approval) fn page(
    rules: &[Rule],
    agents: &[AgentInfo],
    edit: Option<&Rule>,
    now: i64,
) -> Markup {
    let scope = edit.map(|rule| &rule.scope);
    let content = html! {
        main.wide {
            h1 { "Automatic approvals" }
            p.lead { "An enabled rule can issue a new grant whenever the agent asks for the reviewed access." }
            details.card.rule-config open[edit.is_some() || rules.is_empty()] {
                summary { @if edit.is_some() { "Review changes to rule" } @else { "Add a rule" } }
                form.rule-form action="/automatic/review" method="get" {
                    @if let Some(rule) = edit {
                        input type="hidden" name="replace" value=(rule.id);
                    }
                    label.label for="rule-agent" { "Key-signed agent or device" }
                    select #rule-agent name="agent" required {
                        @for agent in agents.iter().filter(|agent| agent.revoked_at.is_none() && agent.fingerprint.is_some()) {
                            option value=(agent.name) selected[scope.is_some_and(|scope| scope.agent == agent.name)] { (agent.name) }
                        }
                    }
                    label.label for="rule-repositories" { "Repositories" }
                    input #rule-repositories name="repositories" type="text" required
                        value=(scope.map_or("", |scope| scope.repository.name.as_str()))
                        placeholder="owner/repo" spellcheck="false" autocapitalize="off";
                    p.detail { "Separate up to ten repositories with commas." }
                    label.label for="rule-extras" { "Extra GitHub permissions" }
                    input #rule-extras name="extras" type="text"
                        value=(scope.and_then(|scope| scope.extras.as_ref()).map_or_else(String::new, ToString::to_string))
                        placeholder="checks:read,actions:read" spellcheck="false" autocapitalize="off";
                    (limits(scope.map_or(Window::M15, |scope| scope.cap), scope.and_then(|scope| scope.expires_at)))
                    button.btn.ghost type="submit" { "Review rule" }
                }
            }
            @for rule in rules {
                section.card.rule-card {
                    h2 { code { (rule.scope.repository.name) } }
                    span.chip {
                        @if rule.state == "paused" { "Paused" }
                        @else if rule.state == "needs_review" { "Needs review" }
                        @else if rule.scope.expires_at.is_some_and(|end| end <= now) { "Expired" }
                        @else { "Enabled" }
                    }
                    (scope_details(&rule.scope))
                    div.btns {
                        a.btn.ghost href=(format!("/automatic?edit={}", rule.id)) {
                            @if rule.state == "paused" || rule.state == "needs_review" { "Review and enable" } @else { "Edit rule" }
                        }
                        @if rule.state == "enabled" {
                            button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/pause", rule.id)) {
                                "Pause rule and revoke"
                            }
                        }
                        a.btn.ghost href=(format!("/history?rule={}", rule.id)) { "View history" }
                        button.btn.deny type="button" data-stop-rule=(format!("/automatic/{}/delete", rule.id)) {
                            "Delete rule"
                        }
                    }
                }
            }
            p.result #result role="status" {}
        }
    };
    layout("Automatic approvals", Some(Nav::Automatic), true, &content)
}

pub(in crate::approval) fn review(
    plan: &RulePlan,
    digest: &str,
    input: &str,
    approval: Option<(Window, &PendingView)>,
) -> Markup {
    let content = html! {
        main.wide {
            h1 { "Review automatic approval" }
            @if let Some((window, view)) = approval {
                section.card.rule-review {
                    h2 { "Current request" }
                    p { bdi { (view.request.goal) } }
                    p { "Approve this request for " (window_words(window)) "." }
                    p { "Fingerprint " code { (view.fingerprint.words()) } }
                    @if let Some(github) = &view.github {
                        @for replacement in &github.replaces {
                            p { "Ends grant " code { (replacement.grant_id) } "." }
                        }
                    }
                    @if let [scope] = plan.scopes.as_slice() {
                        form.rule-form action="" method="get" {
                            input type="hidden" name="window" value=(window);
                            (limits(scope.cap, scope.expires_at))
                            button.btn.ghost type="submit" { "Review new limits" }
                        }
                    }
                }
            }
            @for scope in &plan.scopes {
                section.card.rule-review {
                    h2 { code { (scope.repository.name) } }
                    (scope_details(scope))
                    p.detail { "GitHub repository ID " (scope.repository.id) }
                }
            }
            p { "The agent can ask again after a grant ends. GitHub tokens already issued can last an hour from minting." }
            button.btn.approve #enable-rule type="button" data-input=(input) data-digest=(digest) {
                @if approval.is_some() { "Approve request and enable rule" } @else { "Enable with passkey" }
            }
            p.result #result role="status" {}
        }
    };
    layout(
        "Review automatic approval",
        Some(Nav::Automatic),
        true,
        &content,
    )
}

fn limits(cap: Window, expires_at: Option<i64>) -> Markup {
    html! {
        label.label for="rule-cap" { "Maximum grant duration" }
        input #rule-cap name="cap" type="text" value=(cap) required
            spellcheck="false" autocapitalize="off";
        label.label for="rule-end" { "Rule end date (optional)" }
        input #rule-end type="datetime-local" data-end=[expires_at];
        input type="hidden" name="expires_at" disabled;
    }
}

fn scope_details(scope: &RuleScope) -> Markup {
    html! {
        div.field {
            span.label { "Agent" }
            span { bdi { (scope.agent) } }
            code.detail { (scope.key_fingerprint) }
        }
        div.field {
            span.label { "GitHub permissions" }
            span.permissions {
                @for permission in scope.permissions.iter() {
                    code.perm { (permission) }
                }
            }
        }
        p { "Each grant lasts up to " (window_words(scope.cap)) "." }
        @if let Some(expires) = scope.expires_at {
            @let (date, time) = utc_parts(expires);
            p { "Automatic approval ends " (date) " " (time) "." }
        } @else {
            p { "Rule stays on until paused." }
        }
    }
}

pub(in crate::approval) fn version(id: &Id, revision: i64, scope: &RuleScope) -> Markup {
    let content = html! {
        main.wide {
            h1 { "Automatic approval rule version " (revision) }
            section.card.rule-review {
                h2 { code { (scope.repository.name) } }
                (scope_details(scope))
                p.detail { "GitHub repository ID " (scope.repository.id) }
                a href=(format!("/history?rule={id}")) { "View rule history" }
            }
        }
    };
    layout(
        "Automatic approval rule version",
        Some(Nav::History),
        false,
        &content,
    )
}
