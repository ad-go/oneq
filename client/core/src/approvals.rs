//! Logins to a relay's /admin page waiting for this device's confirmation (server-go/approval.go).
//!
//! The page can be opened on any relay while this node is connected to another one, so every configured relay is
//! asked, each by its own task with its own [`Control`]. A decision proves possession of the node key over a
//! challenge the relay issued for that request. Relays that do not use the feature, or an account that may not
//! approve, are asked again only after a long pause; a refused login pauses longer still, not to lock the account.
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use rustls::ClientConfig;
use serde_json::{json, Value};

use crate::control::{Control, LoginRefused};
use crate::status::ApprovalInfo;
use crate::wire::Identity;
use crate::{Config, Status};

const POLL: Duration = Duration::from_secs(4);
const AFTER_ERROR: Duration = Duration::from_secs(20);
const NOT_USED: Duration = Duration::from_secs(300);
const REFUSED: Duration = Duration::from_secs(900);

pub(crate) fn spawn(cfg: &Config, tls: Arc<ClientConfig>, identity: Arc<Identity>, status: Arc<Status>) -> Vec<tokio::task::JoinHandle<()>> {
    cfg.relays
        .iter()
        .filter_map(|relay| {
            let control = Control::new(vec![relay.clone()], &cfg.community, &cfg.user, &cfg.password, tls.clone()).ok()?;
            Some(tokio::spawn(follow(control, identity.clone(), status.clone())))
        })
        .collect()
}

async fn follow(mut control: Control, identity: Arc<Identity>, status: Arc<Status>) {
    let relay = control.base().to_string();
    let id = identity.node_id();
    // the challenges of the requests listed last, by request id
    let mut challenges: Vec<(String, Value)> = Vec::new();
    loop {
        for (request, approve) in status.take_decisions(&relay) {
            let Some((_, challenge)) = challenges.iter().find(|(r, _)| *r == request) else { continue };
            let sent = async {
                let pop = identity.pop_answer(challenge)?;
                control.decide_approval(&id, &request, &json!({"approve": approve, "pop": pop})).await
            }
            .await;
            match sent {
                Ok(()) => status.note(format!("admin login on {relay} {}", if approve { "approved" } else { "refused" })),
                Err(e) => status.note(format!("admin login on {relay}: the answer was not accepted: {e:#}")),
            }
            challenges.retain(|(r, _)| *r != request);
            status.remove_approval(&relay, &request);
        }
        let wait = match list(&mut control, &id).await {
            Ok((infos, fresh)) => {
                let new = status.set_approvals(&relay, infos);
                if new > 0 {
                    status.note(format!("an admin login on {relay} waits for your confirmation"));
                }
                challenges = fresh;
                POLL
            }
            Err(e) => {
                status.set_approvals(&relay, Vec::new());
                challenges.clear();
                let text = e.to_string();
                if e.downcast_ref::<LoginRefused>().is_some() {
                    REFUSED
                } else if text.starts_with("HTTP 403") || text.starts_with("HTTP 404") {
                    NOT_USED
                } else {
                    tracing::debug!("approvals on {relay}: {e:#}");
                    AFTER_ERROR
                }
            }
        };
        // a decision is sent at once, the next poll waits
        let mut slept = Duration::ZERO;
        while slept < wait && !status.has_decision(&relay) {
            tokio::time::sleep(Duration::from_millis(250)).await;
            slept += Duration::from_millis(250);
        }
    }
}

type Listed = (Vec<ApprovalInfo>, Vec<(String, Value)>);

async fn list(control: &mut Control, id: &[u8; 16]) -> Result<Listed> {
    let relay = control.base().to_string();
    let v = control.list_approvals(id).await?;
    Ok(parse(&relay, &v))
}

/// Text from the relay is shown to the user: printable ASCII only, and short.
fn clean(v: &Value, max: usize) -> String {
    v.as_str().unwrap_or("").chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(max).collect()
}

fn parse(relay: &str, v: &Value) -> Listed {
    let mut infos = Vec::new();
    let mut challenges = Vec::new();
    for r in v["requests"].as_array().into_iter().flatten().take(8) {
        let id = clean(&r["id"], 32);
        // the id goes into a URL path
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        challenges.push((id.clone(), r["challenge"].clone()));
        infos.push(ApprovalInfo {
            key: format!("{relay}|{id}"),
            relay: relay.to_string(),
            ip: clean(&r["ip"], 45),
            agent: clean(&r["agent"], 120),
            age: r["age"].as_u64().unwrap_or(0),
        });
    }
    (infos, challenges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_parsed_and_cleaned() {
        let v = json!({"requests": [
            {"id": "ab12", "ip": "1.2.3.4", "agent": "Fire\u{202e}fox\n", "age": 3, "challenge": {"nonce": "x"}},
            {"id": "../x", "ip": "1.2.3.4"},
        ]});
        let (infos, challenges) = parse("https://x", &v);
        assert_eq!(infos.len(), 1);
        assert_eq!((infos[0].key.as_str(), infos[0].agent.as_str()), ("https://x|ab12", "Firefox"));
        assert_eq!(challenges.len(), 1);
    }
}
