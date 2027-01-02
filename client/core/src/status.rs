//! Shared, serializable state that user interfaces (CLI, Flutter) poll.
use std::sync::Mutex;

use serde::Serialize;

#[derive(Clone, Default, Serialize, Debug)]
pub struct PeerInfo {
    pub name: String,
    pub ip: String,
    pub online: bool,
    pub session: bool,
    /// "direct", "relay" or "-" when there is no session
    pub path: String,
    /// administrator marked this node as an exit node
    pub exit_node: bool,
    /// public IP:port the node measured against the STUN service (its internet-facing address)
    pub public_ip: String,
    /// smoothed round-trip time to this peer in milliseconds (None until a ping is received)
    pub rtt_ms: Option<f64>,
}

/// A network routed through a gateway member (accepted with `accept_routes`).
#[derive(Clone, Default, Serialize, Debug)]
pub struct RouteInfo {
    /// "192.168.16.0/24"
    pub net: String,
    /// the preferred gateway's mesh address (the operating-system route points at it; the engine picks the live one itself)
    pub via: String,
    pub gateway: String,
    /// the other gateways of the same network, by priority
    pub backups: Vec<String>,
}

/// A login to a relay's /admin page that waits for this device's confirmation.
#[derive(Clone, Default, Serialize, Debug, PartialEq)]
pub struct ApprovalInfo {
    /// "relay|request": what a decision names
    pub key: String,
    pub relay: String,
    /// where the login comes from, as the relay saw it
    pub ip: String,
    pub agent: String,
    /// seconds since it was asked
    pub age: u64,
}

#[derive(Clone, Default, Serialize, Debug)]
pub struct Snapshot {
    pub approvals: Vec<ApprovalInfo>,
    /// NAT measured with the relay's STUN service: open, cone, port-restricted, symmetric, blocked, unknown
    pub nat_type: String,
    pub nat_public: String,
    pub nat_inbound: Option<bool>,
    /// the router's port-mapping protocol that opened `nat_public`, when one did: "pcp", "natpmp" or "upnp" (empty: no router mapping involved,
    /// the NAT is naturally open or the path to peers is plain UDP hole punching instead)
    pub nat_via: String,
    /// "idle", "connecting", "connected", "error", "stopped"
    pub state: String,
    pub message: String,
    pub ip: String,
    pub mac: String,
    pub prefix: u8,
    pub mtu: u16,
    pub community: String,
    pub relay_url: String,
    pub relay_connected: bool,
    pub peers: Vec<PeerInfo>,
    pub routes: Vec<RouteInfo>,
    /// every accepted routed network ("192.168.16.0/24"), also those whose gateway is not known yet: Android adds them to the VPN interface
    pub route_nets: Vec<String>,
    /// every network the community announces, whether or not `accept_routes` is on — for display, so the
    /// user can see what is available (and toggle `accept_routes`) before any of it is actually installed
    pub announced_routes: Vec<RouteInfo>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub log: Vec<String>,
    /// settings last pushed from /admin; the apps take them over
    pub pushed: Option<crate::push::Pushed>,
    /// result of the update check (filled from `crate::update` when the snapshot is taken); `null` until a check ran
    pub update: Option<crate::update::UpdateResult>,
}

#[derive(Default)]
pub struct Status {
    inner: Mutex<Snapshot>,
    /// answers of the user to pending admin logins, not yet sent: (key, approve)
    decisions: Mutex<Vec<(String, bool)>>,
    /// someone can keep pushed settings (the service), so the channel to /admin is opened
    takes_push: std::sync::atomic::AtomicBool,
    /// a push not yet applied
    push: Mutex<Option<crate::push::Pushed>>,
}

const LOG_LINES: usize = 200;

impl Status {
    pub fn new() -> Self {
        let s = Status::default();
        s.update(|x| x.state = "idle".into());
        s
    }

    pub fn snapshot(&self) -> Snapshot {
        let mut s = self.inner.lock().unwrap().clone();
        s.update = crate::update::last();
        s
    }

    pub fn accept_push(&self) {
        self.takes_push.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn takes_push(&self) -> bool {
        self.takes_push.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Adds to what is waiting: a later push does not lose an earlier one.
    pub(crate) fn push_received(&self, change: crate::push::Pushed) {
        let mut p = self.push.lock().unwrap();
        let all = p.get_or_insert_with(Default::default);
        if !change.relays.is_empty() {
            all.relays = change.relays;
        }
        if !change.name.is_empty() {
            all.name = change.name;
        }
    }

    pub fn take_push(&self) -> Option<crate::push::Pushed> {
        self.push.lock().unwrap().take()
    }

    /// The user's answer to the pending admin login `key`; ignored when no such request is listed.
    pub fn decide(&self, key: &str, approve: bool) -> bool {
        if !self.inner.lock().unwrap().approvals.iter().any(|a| a.key == key) {
            return false;
        }
        let mut d = self.decisions.lock().unwrap();
        if !d.iter().any(|(k, _)| k == key) {
            d.push((key.to_string(), approve));
        }
        true
    }

    pub(crate) fn has_decision(&self, relay: &str) -> bool {
        self.decisions.lock().unwrap().iter().any(|(k, _)| k.split_once('|').is_some_and(|(r, _)| r == relay))
    }

    /// The answers for one relay, as (request id, approve).
    pub(crate) fn take_decisions(&self, relay: &str) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        self.decisions.lock().unwrap().retain(|(k, approve)| match k.split_once('|') {
            Some((r, id)) if r == relay => {
                out.push((id.to_string(), *approve));
                false
            }
            _ => true,
        });
        out
    }

    /// Replaces the requests of one relay; returns how many were not listed before.
    pub(crate) fn set_approvals(&self, relay: &str, list: Vec<ApprovalInfo>) -> usize {
        let mut s = self.inner.lock().unwrap();
        let new = list.iter().filter(|a| !s.approvals.iter().any(|b| b.key == a.key)).count();
        s.approvals.retain(|a| a.relay != relay);
        s.approvals.extend(list);
        new
    }

    pub(crate) fn remove_approval(&self, relay: &str, request: &str) {
        self.update(|s| s.approvals.retain(|a| a.key != format!("{relay}|{request}")));
    }

    pub fn update(&self, f: impl FnOnce(&mut Snapshot)) {
        f(&mut self.inner.lock().unwrap());
    }

    pub fn set_state(&self, state: &str, message: &str) {
        self.update(|s| {
            s.state = state.into();
            s.message = message.into();
        });
    }

    /// Log line for the user (also goes to `tracing`).
    pub fn note(&self, msg: impl Into<String>) {
        let msg = msg.into();
        tracing::info!("{msg}");
        self.update(|s| {
            s.log.push(msg);
            if s.log.len() > LOG_LINES {
                let cut = s.log.len() - LOG_LINES;
                s.log.drain(..cut);
            }
        });
    }
}
