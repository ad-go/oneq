//! Keeps the node's own sockets outside the VPN it provides.
//!
//! With an exit node the default route goes into the TUN device. On Android the sockets that carry the tunnel (relay,
//! UDP to peers, router port mapping) must be excluded one by one (`VpnService.protect`), or they loop into it. The
//! platform layer installs the hook; everywhere else it is absent and these functions change nothing.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

type Hook = Arc<dyn Fn(i32) -> bool + Send + Sync>;

static HOOK: RwLock<Option<Hook>> = RwLock::new(None);
/// Last good answer per relay: with an exit node, DNS itself goes through the tunnel, which may be what is being rebuilt.
static RESOLVED: Mutex<Option<HashMap<String, Vec<SocketAddr>>>> = Mutex::new(None);

pub fn set_hook(hook: Option<Hook>) {
    *HOOK.write().unwrap() = hook;
}

#[cfg(unix)]
pub fn socket<S: std::os::fd::AsRawFd>(s: &S) {
    let hook = HOOK.read().unwrap().clone();
    if let Some(h) = hook {
        if !h(s.as_raw_fd()) {
            tracing::warn!("could not keep a socket outside the VPN");
        }
    }
}

#[cfg(not(unix))]
pub fn socket<S>(_s: &S) {}

pub async fn udp_bind<A: tokio::net::ToSocketAddrs>(addr: A) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(addr).await?;
    socket(&s);
    Ok(s)
}

async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let key = format!("{host}:{port}");
    let fresh = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await {
        Ok(Ok(a)) => Ok(a.collect::<Vec<_>>()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "name resolution timed out")),
    };
    let mut cache = RESOLVED.lock().unwrap();
    let cache = cache.get_or_insert_with(HashMap::new);
    match fresh {
        Ok(a) if !a.is_empty() => {
            cache.insert(key, a.clone());
            Ok(a)
        }
        other => match cache.get(&key) {
            Some(a) => Ok(a.clone()),
            None => other,
        },
    }
}

/// `TcpStream::connect` for the node's own connections.
pub async fn tcp_connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let mut last = io::Error::new(io::ErrorKind::NotFound, "the name has no address");
    for addr in resolve(host, port).await? {
        let s = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        socket(&s);
        match s.connect(addr).await {
            Ok(c) => return Ok(c),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connects_by_name_and_by_bracketed_address() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tcp_connect("127.0.0.1", port).await.unwrap();
        tcp_connect("[127.0.0.1]", port).await.unwrap();
    }
}
