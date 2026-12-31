//! SOCKS5 server for the devices on this phone's Wi-Fi hotspot, so that they reach the LAN networks routed through the
//! mesh. CONNECT only. It listens only on the hotspot address, serves only clients of the hotspot subnet, always asks
//! for a user and password (RFC 1929) and connects only to addresses inside the routed networks. The connections are
//! ordinary sockets of the app: the VPN interface carries them.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::socks::Subnet;

const MAX_CLIENTS: usize = 128;
/// After this many wrong passwords within a minute nobody is let in until the minute is over.
const MAX_FAILURES: u32 = 10;

/// The networks that may be reached, read at every connection (they follow the registry).
pub type Allowed = Arc<dyn Fn() -> Vec<Subnet> + Send + Sync>;

#[derive(Clone, PartialEq, Deserialize)]
struct Options {
    /// hotspot address and port, "192.168.43.1:1080"
    bind: SocketAddrV4,
    prefix: u8,
    user: String,
    password: String,
}

struct Server {
    user: String,
    password: String,
    clients: Subnet,
    allowed: Allowed,
    failures: Mutex<(Instant, u32)>,
}

impl Server {
    fn locked_out(&self) -> bool {
        let f = self.failures.lock().unwrap();
        f.1 >= MAX_FAILURES && f.0.elapsed() < Duration::from_secs(60)
    }

    fn failed(&self) {
        let mut f = self.failures.lock().unwrap();
        if f.0.elapsed() >= Duration::from_secs(60) {
            *f = (Instant::now(), 0);
        }
        f.1 += 1;
    }

    /// Inside a routed network, and never back into the hotspot itself or onto this phone.
    fn may_reach(&self, a: Ipv4Addr) -> bool {
        !a.is_loopback() && !a.is_unspecified() && !self.clients.contains(a) && (self.allowed)().iter().any(|n| n.prefix > 0 && n.contains(a))
    }
}

async fn serve(listener: TcpListener, server: Arc<Server>) {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        let Ok((s, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let SocketAddr::V4(peer) = peer else { continue };
        if !server.clients.contains(*peer.ip()) || server.locked_out() {
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let server = server.clone();
        tokio::spawn(async move {
            let _ = handle(s, server).await;
            drop(slot);
        });
    }
}

async fn reply(s: &mut TcpStream, code: u8) -> Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

async fn field(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut v = vec![0u8; s.read_u8().await? as usize];
    s.read_exact(&mut v).await?;
    Ok(v)
}

async fn handshake(s: &mut TcpStream, server: &Server) -> Result<TcpStream> {
    if s.read_u8().await? != 5 {
        bail!("not SOCKS5");
    }
    if !field(s).await?.contains(&2) {
        s.write_all(&[5, 0xff]).await?; // user/password only
        bail!("no acceptable method");
    }
    s.write_all(&[5, 2]).await?;
    if s.read_u8().await? != 1 {
        bail!("bad authentication version");
    }
    let (user, password) = (field(s).await?, field(s).await?);
    let ok = verify_slices_are_equal(&user, server.user.as_bytes()).is_ok() & verify_slices_are_equal(&password, server.password.as_bytes()).is_ok();
    if !ok {
        server.failed();
        tokio::time::sleep(Duration::from_secs(2)).await;
        s.write_all(&[1, 1]).await?;
        bail!("wrong user or password");
    }
    s.write_all(&[1, 0]).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        bail!("bad request");
    }
    let (names, mut addrs): (Option<String>, Vec<Ipv4Addr>) = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            (None, vec![Ipv4Addr::from(a)])
        }
        3 => (Some(String::from_utf8_lossy(&field(s).await?).into_owned()), Vec::new()),
        _ => {
            reply(s, 8).await?;
            bail!("address type not supported");
        }
    };
    let port = s.read_u16().await?;
    if r[1] != 1 {
        reply(s, 7).await?;
        bail!("only CONNECT");
    }
    if let Some(n) = names {
        if let Ok(found) = tokio::net::lookup_host((n.as_str(), port)).await {
            addrs = found.filter_map(|a| if let SocketAddr::V4(a) = a { Some(*a.ip()) } else { None }).collect();
        }
    }
    let Some(dst) = addrs.into_iter().find(|a| server.may_reach(*a)) else {
        reply(s, 2).await?; // not allowed
        bail!("outside the routed networks");
    };
    match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((dst, port))).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => {
            reply(s, if e.kind() == std::io::ErrorKind::ConnectionRefused { 5 } else { 3 }).await?;
            Err(e.into())
        }
        Err(_) => {
            reply(s, 4).await?;
            bail!("timeout");
        }
    }
}

async fn handle(mut s: TcpStream, server: Arc<Server>) -> Result<()> {
    let mut out = tokio::time::timeout(Duration::from_secs(20), handshake(&mut s, &server)).await??;
    reply(&mut s, 0).await?;
    tokio::io::copy_bidirectional(&mut s, &mut out).await?;
    Ok(())
}

fn start(o: &Options, allowed: Allowed) -> Result<tokio::runtime::Runtime> {
    if o.user.is_empty() || o.password.len() < 8 || o.user.len() > 255 || o.password.len() > 255 {
        bail!("a user and a password of at least 8 characters are required");
    }
    if o.bind.ip().is_unspecified() || !(8..=30).contains(&o.prefix) {
        bail!("the proxy listens on the hotspot address only");
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let listener = rt.block_on(TcpListener::bind(o.bind)).with_context(|| format!("listen on {}", o.bind))?;
    crate::protect::socket(&listener);
    let server = Arc::new(Server {
        user: o.user.clone(),
        password: o.password.clone(),
        clients: Subnet { ip: *o.bind.ip(), prefix: o.prefix },
        allowed,
        failures: Mutex::new((Instant::now(), 0)),
    });
    rt.spawn(serve(listener, server));
    Ok(rt)
}

/// Starts, changes or (with an empty string) stops the server. Calling it again with the same options does nothing, so
/// it can be called periodically. `{"bind","prefix","user","password"}`.
pub fn configure(options: &str, allowed: Allowed) -> Result<()> {
    static RUNNING: OnceLock<Mutex<Option<(Options, tokio::runtime::Runtime)>>> = OnceLock::new();
    let mut running = RUNNING.get_or_init(|| Mutex::new(None)).lock().unwrap();
    let wanted: Option<Options> = if options.is_empty() { None } else { Some(serde_json::from_str(options).context("bad proxy options")?) };
    if wanted.as_ref() == running.as_ref().map(|r| &r.0) {
        return Ok(());
    }
    *running = None; // dropping the runtime closes the listener and the connections
    if let Some(o) = wanted {
        let rt = start(&o, allowed)?;
        *running = Some((o, rt));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Greeting, authentication and CONNECT; returns the authentication status and the reply code.
    async fn client(proxy: SocketAddr, password: &str, dst: SocketAddrV4) -> (u8, Option<(u8, TcpStream)>) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(&[5, 1, 2]).await.unwrap();
        let mut two = [0u8; 2];
        c.read_exact(&mut two).await.unwrap();
        assert_eq!(two, [5, 2]);
        let mut a = vec![1, 4];
        a.extend_from_slice(b"oneq");
        a.push(password.len() as u8);
        a.extend_from_slice(password.as_bytes());
        c.write_all(&a).await.unwrap();
        c.read_exact(&mut two).await.unwrap();
        if two[1] != 0 {
            return (two[1], None);
        }
        let mut r = vec![5, 1, 0, 1];
        r.extend_from_slice(&dst.ip().octets());
        r.extend_from_slice(&dst.port().to_be_bytes());
        c.write_all(&r).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        (0, Some((rep[1], c)))
    }

    #[tokio::test]
    async fn requires_the_password_and_stays_inside_the_routed_networks() {
        // loopback stands for both the hotspot and the routed network; `may_reach` refuses loopback, checked below
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = Arc::new(Server {
            user: "oneq".into(),
            password: "correct horse".into(),
            clients: Subnet { ip: Ipv4Addr::new(127, 0, 0, 1), prefix: 8 },
            allowed: Arc::new(|| vec![Subnet { ip: Ipv4Addr::new(192, 168, 16, 0), prefix: 24 }]),
            failures: Mutex::new((Instant::now(), 0)),
        });
        assert!(server.may_reach(Ipv4Addr::new(192, 168, 16, 9)));
        assert!(!server.may_reach(Ipv4Addr::new(192, 168, 17, 9)));
        assert!(!server.may_reach(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!server.may_reach(Ipv4Addr::LOCALHOST));
        tokio::spawn(serve(l, server.clone()));

        let outside = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);
        assert_eq!(client(addr, "correct horse", outside).await.1.unwrap().0, 2);
        assert_ne!(client(addr, "wrong", outside).await.0, 0);
        // a client that offers only "no authentication" is turned away
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut two = [0u8; 2];
        c.read_exact(&mut two).await.unwrap();
        assert_eq!(two, [5, 0xff]);
        for _ in 0..MAX_FAILURES {
            server.failed();
        }
        assert!(server.locked_out());
    }

    #[test]
    fn never_listens_on_every_address_or_without_a_password() {
        let none: Allowed = Arc::new(Vec::new);
        assert!(configure(r#"{"bind":"0.0.0.0:0","prefix":24,"user":"u","password":"12345678"}"#, none.clone()).is_err());
        assert!(configure(r#"{"bind":"127.0.0.1:0","prefix":24,"user":"u","password":"short"}"#, none.clone()).is_err());
        assert!(configure("", none).is_ok());
    }
}
