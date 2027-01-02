//! Settings pushed from a relay's /admin page (relay/control.go): the client side of the live channel.
//!
//! Every configured relay gets its own connection, so the page can be used on any of them. A push is applied only
//! where somebody can keep it (the background service, see `svc::supervise`): the relay list, after a login on the
//! new list succeeded, and the device name. The other fields of the message are for `oneqnode` and are ignored.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::{client_async_tls_with_config, Connector};

use crate::control::{Control, LoginRefused};
use crate::wire::Identity;
use crate::{Config, Status};

const AGAIN: Duration = Duration::from_secs(15);
const NOT_USED: Duration = Duration::from_secs(300);
const REFUSED: Duration = Duration::from_secs(900);
/// our pings keep the path open through NATs; a link that stays silent this long is dead
const PING: Duration = Duration::from_secs(30);
const SILENT: Duration = Duration::from_secs(90);

/// What a push changed, as the service keeps it and the apps adopt it. Empty: that setting was not pushed.
#[derive(Clone, Default, Serialize, Deserialize, Debug, PartialEq)]
pub struct Pushed {
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub name: String,
}

#[derive(Deserialize, Default)]
struct Msg {
    device_name: Option<String>,
    serial: Option<String>,
    exit_node: Option<bool>,
    routes: Option<Vec<String>>,
    #[serde(default)]
    relay_urls: Option<Vec<String>>,
}

/// The changes a message asks for (`None`: nothing new), and what of it this client does not do.
fn wanted(text: &str, relays: &[String], name: &str) -> Result<(Option<Pushed>, Vec<&'static str>)> {
    let m: Msg = serde_json::from_str(text)?;
    let mut out = Pushed::default();
    let mut ignored = Vec::new();
    if let Some(list) = m.relay_urls.filter(|l| !l.is_empty()) {
        let ok = |u: &String| u.len() > 8 && u.len() < 256 && u.starts_with("https://") && !u.chars().any(|c| c.is_control() || c.is_whitespace());
        if list.len() > 8 || !list.iter().all(ok) {
            ignored.push("the relay list (it must be up to 8 https:// URLs)");
        } else if list != relays {
            out.relays = list;
        }
    }
    if let Some(n) = m.device_name {
        let n: String = n.chars().filter(|c| !c.is_control()).collect();
        let n: String = n.trim().chars().take(64).collect();
        if !n.is_empty() && n != name {
            out.name = n;
        }
    }
    if m.serial.is_some() {
        ignored.push("the serial number");
    }
    if m.exit_node.is_some() || m.routes.is_some() {
        ignored.push("exit node / routed networks (only oneqnode does NAT)");
    }
    Ok(((out != Pushed::default()).then_some(out), ignored))
}

pub(crate) fn spawn(cfg: &Config, tls: Arc<ClientConfig>, identity: Arc<Identity>, status: Arc<Status>) -> Vec<tokio::task::JoinHandle<()>> {
    cfg.relays
        .iter()
        .map(|relay| tokio::spawn(follow(relay.clone(), cfg.clone(), tls.clone(), identity.clone(), status.clone())))
        .collect()
}

async fn follow(relay: String, cfg: Config, tls: Arc<ClientConfig>, identity: Arc<Identity>, status: Arc<Status>) {
    let Ok(mut control) = Control::new(vec![relay.clone()], &cfg.community, &cfg.user, &cfg.password, tls.clone()) else { return };
    control.set_identity(identity.clone());
    loop {
        let wait = match listen(&mut control, &cfg, &tls, &identity, &status).await {
            Ok(true) => AGAIN,
            Ok(false) => NOT_USED,
            Err(e) => {
                tracing::debug!("push channel on {relay}: {e:#}");
                match e.downcast_ref::<WsError>() {
                    Some(WsError::Http(r)) if r.status().as_u16() == 401 => control.invalidate_token(),
                    Some(WsError::Http(r)) if r.status().as_u16() == 403 => control.forget_proof(),
                    _ => {}
                }
                if e.downcast_ref::<LoginRefused>().is_some() {
                    REFUSED
                } else {
                    AGAIN
                }
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// One connection. `Ok(false)`: the relay has no such channel.
async fn listen(control: &mut Control, cfg: &Config, tls: &Arc<ClientConfig>, identity: &Identity, status: &Status) -> Result<bool> {
    let id = identity.node_id();
    let Some(proof) = control.pop_proof(&id, &identity.pub_bytes).await? else { return Ok(false) };
    let token = control.token().ok_or_else(|| anyhow!("not logged in"))?.to_string();
    let base = control.base().replacen("https://", "wss://", 1).replacen("http://", "ws://", 1);
    let pop = {
        use base64::Engine as _;
        let b = base64::engine::general_purpose::STANDARD.encode(proof.to_string());
        b.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
    };
    let url = format!("{base}/v1/c/{}/n/{}/control?pop={pop}", cfg.community, hex::encode(id));
    let mut req = url.as_str().into_client_request()?;
    req.headers_mut().insert("Authorization", format!("Bearer {token}").parse()?);
    let host = req.uri().host().ok_or_else(|| anyhow!("the relay URL has no host"))?.to_string();
    let port = req.uri().port_u16().unwrap_or(if req.uri().scheme_str() == Some("ws") { 80 } else { 443 });
    let tcp = crate::protect::tcp_connect(&host, port).await?;
    let (ws, _) = client_async_tls_with_config(req, tcp, None, Some(Connector::Rustls(tls.clone()))).await?;
    let (mut tx, mut rx) = ws.split();
    let mut heard = Instant::now();
    let mut ping = tokio::time::interval(PING);
    loop {
        tokio::select! {
            m = rx.next() => match m {
                Some(Ok(Message::Text(t))) => {
                    heard = Instant::now();
                    apply(t.as_str(), control.base(), cfg, tls, status).await;
                }
                Some(Ok(Message::Close(_))) | None => return Ok(true),
                Some(Ok(_)) => heard = Instant::now(),
                Some(Err(e)) => return Err(e.into()),
            },
            _ = ping.tick() => {
                if heard.elapsed() > SILENT {
                    return Err(anyhow!("no answer from the relay"));
                }
                tx.send(Message::Ping(Vec::new().into())).await?;
            }
        }
    }
}

async fn apply(text: &str, from: &str, cfg: &Config, tls: &Arc<ClientConfig>, status: &Status) {
    let (change, ignored) = match wanted(text, &cfg.relays, &cfg.name) {
        Ok(w) => w,
        Err(e) => return status.note(format!("push from {from}: unreadable message ({e})")),
    };
    for what in ignored {
        status.note(format!("push from {from}: ignored {what}"));
    }
    let Some(change) = change else { return };
    // a list nobody answers would cut this device off: it must take our login first
    if !change.relays.is_empty() {
        let mut works = false;
        for url in &change.relays {
            if let Ok(mut c) = Control::new(vec![url.clone()], &cfg.community, &cfg.user, &cfg.password, tls.clone()) {
                if tokio::time::timeout(Duration::from_secs(15), c.login()).await.is_ok_and(|r| r.is_ok()) {
                    works = true;
                    break;
                }
            }
        }
        if !works {
            return status.note(format!("push from {from}: none of the new relays accepts our login, nothing changed"));
        }
    }
    status.note(format!("settings pushed from {from}: applying"));
    status.push_received(change);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_new_relays_and_names_are_taken() {
        let now = list(&["https://a.example"]);
        let (c, ignored) = wanted(r#"{"relay_urls":["https://b.example"],"device_name":" tv \u0007","serial":"1","exit_node":true}"#, &now, "mac").unwrap();
        assert_eq!(c, Some(Pushed { relays: list(&["https://b.example"]), name: "tv".into() }));
        assert_eq!(ignored.len(), 2);
        assert_eq!(wanted(r#"{"relay_urls":["https://a.example"],"device_name":"mac"}"#, &now, "mac").unwrap().0, None);
    }

    #[test]
    fn a_relay_list_that_is_not_https_is_refused() {
        for bad in [r#"{"relay_urls":["http://b.example"]}"#, r#"{"relay_urls":["https://b.example","x"]}"#, r#"{"relay_urls":["https://b.example/ a"]}"#] {
            let (c, ignored) = wanted(bad, &[], "").unwrap();
            assert_eq!((c, ignored.len()), (None, 1), "{bad}");
        }
        assert!(wanted("not json", &[], "").is_err());
    }
}
