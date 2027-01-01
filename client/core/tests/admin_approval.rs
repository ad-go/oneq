//! A real node against a real relay (server-go): a login to /admin confirmed on the node. Start a relay with
//! `-admin-approvers oneq/alice -seed-user oneq/alice/<password>/member` and give ONEQ_TEST_RELAY, ONEQ_TEST_PASSWORD.
use std::sync::Arc;
use std::time::Duration;

use oneq_core::{client, control::http_request, tls, Config, Status};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};

async fn post(relay: &str, path: &str, body: Value) -> Value {
    let tls = tls::client_config(None).unwrap();
    let (code, b) = http_request(&tls, relay, "POST", path, None, Some(&body.to_string())).await.unwrap();
    assert_eq!(code, 200, "{path}: {}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running relay"]
async fn a_login_is_approved_and_another_refused_by_the_node() {
    let relay = std::env::var("ONEQ_TEST_RELAY").unwrap();
    let dir = std::env::temp_dir().join(format!("oneq-approval-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        relays: vec![relay.clone()],
        community: "oneq".into(),
        user: "alice".into(),
        password: std::env::var("ONEQ_TEST_PASSWORD").unwrap(),
        name: "approval-test".into(),
        key_file: dir.join("node.key").to_string_lossy().into_owned(),
        no_port_mapping: true,
        no_update_check: true,
        ..Default::default()
    };
    let status = Arc::new(Status::new());
    let prepared = client::prepare(cfg, &status).await.unwrap();
    let stop = Arc::new(Notify::new());
    let (_from_tx, from_rx) = mpsc::channel(8);
    let (to_tx, _to_rx) = mpsc::channel(8);
    let node = tokio::spawn(client::run_port(prepared, from_rx, to_tx, status.clone(), stop.clone(), None));

    for approve in [true, false] {
        let q = post(&relay, "/admin/api/approval", json!({})).await;
        let key = format!("{relay}|{}", q["id"].as_str().unwrap());
        let mut listed = false;
        for _ in 0..60 {
            if status.snapshot().approvals.iter().any(|a| a.key == key) {
                listed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(listed, "the node never saw the request: {:?}", status.snapshot().log);
        assert!(status.decide(&key, approve));
        let mut answer = Value::Null;
        for _ in 0..40 {
            answer = post(&relay, "/admin/api/approval/status", json!({"id": q["id"], "secret": q["secret"]})).await;
            if answer["state"] != "pending" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if approve {
            assert_eq!(answer["state"], "approved", "{:?}", status.snapshot().log);
            let tls = tls::client_config(None).unwrap();
            let (code, _) = http_request(&tls, &relay, "GET", "/admin/api/overview", answer["token"].as_str(), None).await.unwrap();
            assert_eq!(code, 200, "the token does not open the admin API");
        } else {
            assert_eq!(answer["state"], "denied");
            assert!(answer.get("token").is_none());
        }
    }
    stop.notify_one();
    let _ = node.await;
    let _ = std::fs::remove_dir_all(dir);
}
