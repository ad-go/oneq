//! Which way out of the exit node our internet traffic takes, when that node has more than one
//! (`oneqnode-go -egress`). The node serves this over plain HTTP on its mesh address and identifies
//! us by our own mesh address; it also remembers the choice.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

pub const PORT: u16 = 8470;

#[derive(Debug, serde::Deserialize)]
pub struct Choice {
    pub id: String,
    #[serde(default)]
    pub ips: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct Reply {
    pub egress: Vec<Choice>,
    pub selected: String,
}

/// The mesh address of the exit node in use, from the service's `status.json`.
pub fn exit_address_of(status_json: &str) -> Option<Ipv4Addr> {
    let v: serde_json::Value = serde_json::from_str(status_json).ok()?;
    v["snapshot"]["routes"].as_array()?.iter().find(|r| r["net"] == "0.0.0.0/1")?["via"].as_str()?.parse().ok()
}

/// Read the choices (`select: None`) or make one.
pub fn request(addr: SocketAddr, select: Option<&str>) -> Result<Reply> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).with_context(|| format!("the exit node at {addr} offers no egress selection"))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let req = match select {
        None => format!("GET /v1/egress HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        Some(id) => {
            let body = serde_json::json!({ "id": id }).to_string();
            format!("POST /v1/egress HTTP/1.1\r\nHost: {addr}\r\nX-Oneq: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        }
    };
    s.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    s.take(16 * 1024).read_to_end(&mut raw)?;
    parse(&String::from_utf8_lossy(&raw))
}

fn parse(response: &str) -> Result<Reply> {
    let (head, body) = response.split_once("\r\n\r\n").context("bad answer from the exit node")?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        bail!("the exit node refused: {} {}", status, body.trim());
    }
    // the answer is small enough that the node sends it with a length, not chunked
    serde_json::from_str(body.trim()).context("bad answer from the exit node")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_node_address_and_answer_are_read() {
        let st = r#"{"snapshot":{"routes":[{"net":"192.168.0.0/24","via":"10.10.0.241"},{"net":"0.0.0.0/1","via":"10.10.0.189"}]}}"#;
        assert_eq!(exit_address_of(st), Some(Ipv4Addr::new(10, 10, 0, 189)));
        assert_eq!(exit_address_of(r#"{"snapshot":{"routes":[]}}"#), None);
        let r = parse("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{\"egress\":[{\"id\":\"eth1\",\"ips\":[\"1.2.3.4\"]}],\"selected\":\"auto\"}\n").unwrap();
        assert_eq!((r.egress[0].id.as_str(), r.selected.as_str()), ("eth1", "auto"));
        assert!(parse("HTTP/1.1 400 Bad Request\r\n\r\nunknown egress id").is_err());
    }
}
