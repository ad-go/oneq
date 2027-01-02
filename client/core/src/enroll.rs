//! Enrollment of this device with a one-time code from the relay's /admin page (relay/enroll.go): the code
//! comes as a link (`oneq://host/code`) or in the installer's file name (`…~host~code.msi`, "+" before a
//! port), and buys the connection settings once. The password is never part of it.
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

const CODE_LEN: usize = 24;

fn valid(host: &str, code: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && port.map_or(true, |p| p.parse::<u16>().is_ok())
        && code.len() == CODE_LEN
        && code.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
}

/// (host[:port], code) from a link or from the name of an installer.
pub fn parse(text: &str) -> Option<(String, String)> {
    let t = text.trim();
    let (host, code) = match t.strip_prefix("oneq://") {
        Some(rest) => {
            let (h, c) = rest.split_once('/')?;
            (h.to_string(), c.to_string())
        }
        // the address of the relay's setup page is as good as the link
        None if t.starts_with("https://") => {
            let (h, c) = t.strip_prefix("https://")?.split_once("/enroll#")?;
            (h.to_string(), c.to_string())
        }
        None => {
            let file = t.rsplit(['/', '\\']).next()?;
            let mut parts = file.split('~').skip(1);
            let host = parts.next()?.replace('+', ":");
            // a browser may add " (1)" to a second download
            let code: String = parts.next()?.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
            (host, code)
        }
    };
    valid(&host, &code).then_some((host, code))
}

/// The settings file (format `oneq-settings`) the code stands for.
pub async fn fetch(text: &str) -> Result<String> {
    let (host, code) = parse(text).ok_or_else(|| anyhow!("This is not a oneq enrollment link."))?;
    let tls = crate::tls::client_config(None)?;
    let body = json!({ "code": code }).to_string();
    let (status, answer) = crate::control::http_request(&tls, &format!("https://{host}"), "POST", "/v1/enroll", None, Some(&body))
        .await
        .with_context(|| format!("ask {host}"))?;
    match status {
        200 => {}
        404 => bail!("This code was already used or has expired. Ask your administrator for a new one."),
        429 => bail!("Too many attempts, try again in a minute."),
        _ => bail!("{host} answered HTTP {status}"),
    }
    let v: Value = serde_json::from_slice(&answer).context("unreadable answer")?;
    if v["format"] != "oneq-settings" || v["version"] != 1 || !v["settings"].is_object() {
        bail!("{host} did not send oneq settings");
    }
    Ok(v.to_string())
}

/// The relays a device with no settings announces itself to, so that /admin on any of them shows it.
const SETUP_RELAYS: [&str; 3] = ["x.1q.ro", "y.1q.ro", "z.1q.ro"];

/// This run's identity in the waiting list: only its holder is handed what an administrator sends.
fn waiting_token() -> Result<&'static str> {
    static TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if TOKEN.get().is_none() {
        let mut b = [0u8; 32];
        aws_lc_rs::rand::fill(&mut b).map_err(|_| anyhow!("no randomness"))?;
        let _ = TOKEN.set(hex::encode(b));
    }
    Ok(TOKEN.get().map(String::as_str).unwrap_or_default())
}

/// One question to every setup relay: {"settings": file text} once an administrator sent them from /admin,
/// else {"code"}, the short code this device is listed under.
pub async fn wait_once(name: &str) -> Result<Value> {
    let tls = crate::tls::client_config(None)?;
    let body = json!({ "token": waiting_token()?, "name": name, "os": std::env::consts::OS }).to_string();
    let mut code = None;
    for host in SETUP_RELAYS {
        let url = format!("https://{host}");
        let ask = crate::control::http_request(&tls, &url, "POST", "/v1/waiting", None, Some(&body));
        let Ok(Ok((status, answer))) = tokio::time::timeout(Duration::from_secs(4), ask).await else { continue };
        let Ok(v) = serde_json::from_slice::<Value>(&answer) else { continue };
        if status == 200 && v["format"] == "oneq-settings" && v["version"] == 1 && v["settings"].is_object() {
            return Ok(json!({ "settings": v.to_string() }));
        }
        if status == 202 {
            code = v["code"].as_str().map(String::from);
        }
    }
    code.map(|c| json!({ "code": c })).ok_or_else(|| anyhow!("no relay answered"))
}

pub fn wait_blocking(name: &str) -> Result<String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(wait_once(name)).map(|v| v.to_string())
}

pub fn fetch_blocking(text: &str) -> Result<String> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(30), fetch(text)).await.map_err(|_| anyhow!("the relay did not answer"))? })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: &str = "abcdefghijklmnopqrstuv27";

    #[test]
    fn reads_a_link_and_an_installer_name() {
        let want = Some(("x.example".to_string(), CODE.to_string()));
        assert_eq!(parse(&format!(" oneq://x.example/{CODE}\n")), want);
        assert_eq!(parse(&format!("https://x.example/enroll#{CODE}")), want);
        assert_eq!(parse(&format!(r"C:\Users\a~b\Downloads\oneq-client-windows-x64~x.example~{CODE} (1).msi")), want);
        assert_eq!(parse(&format!("oneq-client-windows-x64~r.example+8443~{CODE}.msi")).unwrap().0, "r.example:8443");
    }

    #[test]
    fn refuses_the_rest() {
        for t in [
            r"C:\Downloads\oneq-client-windows-x64.msi".to_string(),
            format!("https://x.example/{CODE}"),
            format!("oneq://x.example/{CODE}/more"),
            format!("oneq://evil@x.example/{CODE}"),
            "oneq://x.example/short".to_string(),
        ] {
            assert_eq!(parse(&t), None, "{t}");
        }
    }
}
