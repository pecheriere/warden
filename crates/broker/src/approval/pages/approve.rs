//! The approval page for a pending request.

use maud::{Markup, html};

use super::{
    destination_access, github_token, icon, key_icon, layout, release, stated_fields, window_words,
};
use warden_broker_proto::Window;

use crate::requests::{Destination, LinkHosts, PendingView};

/// The approval page for a pending request: the details on one side, the
/// fingerprint and the decision (grant window, Approve, Deny) on the other.
#[must_use]
pub fn approve(view: &PendingView, hosts: &LinkHosts, now: i64) -> Markup {
    let remaining = (view.expires_at - now).max(0);
    let clock = html! {
        circle cx="12" cy="12" r="9" {}
        path d="M12 7v5l3 2" {}
    };
    // The script sends `data-target` back when the approval begins, binding
    // it to the destination shown here.
    let content = html! {
        main.split #approval data-target=(view.destination_digest()) {
            div.col {
                span.chip {
                    (icon(14, "2.4", &clock))
                    span {
                        "Pending · "
                        // The script rewrites the whole phrase: "expires in
                        // m:ss", then "expired".
                        span #countdown data-remaining=(remaining) {
                            "expires in " (remaining / 60) " min"
                        }
                    }
                }
                h1 { "Approve access?" }
                // Access before goal: the decision comes first, and long
                // agent-written text cannot push it off screen.
                section.card {
                    div.field {
                        span.label { "Requested by" }
                        span.who { bdi { (view.agent) } }
                    }
                    div.field.tight {
                        span.label { "Access" }
                        (destination_access(&view.agent, &view.request, &view.destination, view.github.as_ref()))
                        span.detail { "Asked for " (window_words(view.request.window)) "." }
                    }
                    div.field {
                        span.label { "Goal" }
                        span { bdi { (view.request.goal) } }
                    }
                    (stated_fields(&view.request, hosts))
                    @if let (Destination::Release(policy), Some(facts)) = (&view.destination, &view.release) {
                        (release::facts(&view.request, policy, facts))
                    }
                }
            }
            div.col {
                section.fp {
                    span.label { "Fingerprint · must match the agent" }
                    code.fingerprint { (view.fingerprint.words()) }
                    span.fp-hex { "In hex " code { (view.fingerprint) } }
                }
                div.actions {
                    @let not_approvable = github_token::not_approvable(view);
                    @if let Some(message) = &not_approvable {
                        (message)
                    } @else {
                        (window_picker(view))
                    }
                    div.btns {
                        @if not_approvable.is_none() {
                            button.btn.approve #approve type="button" aria-label="Approve with passkey" {
                                (icon(20, "2.2", &key_icon())) span { "Approve" span.passkey-caption { " with passkey" } }
                            }
                        }
                        button.btn.deny #deny type="button" { "Deny" }
                    }
                    @if not_approvable.is_none() && crate::approval::automatic::rule_offered(view) {
                        button.btn.ghost #set-up-rule type="button" { "Approve and set up automatic approval" }
                    }
                    p.result #result role="status" {}
                }
            }
        }
    };
    layout("Approve access", None, true, &content)
}

/// The editable window starts at what the agent asked for.
fn window_picker(view: &PendingView) -> Markup {
    let requested = view.request.window;
    html! {
        fieldset {
            legend.label { "Grant for" }
            div.seg {
                @for preset in [Window::M15, Window::D1, Window::D30] {
                    button type="button" data-window=(preset.to_string())
                        aria-pressed=(if preset == requested { "true" } else { "false" }) {
                        (window_words(preset))
                    }
                }
            }
            div.window-field {
                label.label for="grant-window" { "Duration" }
                input #grant-window type="text" value=(requested.to_string())
                    spellcheck="false" autocapitalize="off" autocomplete="off"
                    aria-describedby="window-range";
            }
            p.detail #window-range { "Use 1m to 365d, e.g. 2h30m." }
        }
    }
}
