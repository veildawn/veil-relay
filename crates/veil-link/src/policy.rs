//! Only the host can change this allow-list. A relay login is never a VP grant.
use iroh::{
    EndpointId,
    endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks, WeakConnectionHandle},
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use veil_link_proto::{PAIR, VP};

#[derive(Default, Clone)]
pub struct Policy(Arc<Mutex<Rules>>);
#[derive(Default)]
struct Rules {
    paired: HashSet<EndpointId>,
    window: Option<Window>,
    live: HashMap<usize, WeakConnectionHandle>,
}

struct Window {
    expires: Instant,
    remaining: u8,
    blocked: HashSet<EndpointId>,
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Policy")
    }
}

impl Rules {
    fn active(&mut self) -> Vec<Connection> {
        let mut live = Vec::new();
        self.live.retain(|_, weak| {
            if let Some(conn) = weak.upgrade()
                && conn.close_reason().is_none()
            {
                live.push(conn);
                true
            } else {
                false
            }
        });
        live
    }

    fn close_pairs(&mut self) {
        self.window = None;
        for conn in self.active().into_iter().filter(|c| c.alpn() == PAIR) {
            conn.close(1u32.into(), b"window_closed");
        }
    }

    fn admit(&mut self, conn: &Connection) -> bool {
        let id = conn.remote_id();
        let live = self.active();
        let ids = live.iter().map(|c| c.remote_id()).collect::<HashSet<_>>();
        if (!ids.contains(&id) && ids.len() >= 8)
            || live.iter().filter(|c| c.remote_id() == id).count() >= 2
        {
            return false;
        }
        match conn.alpn() {
            VP if self.paired.contains(&id) => {}
            PAIR => {
                let Some(window) = self.window.as_mut() else {
                    return false;
                };
                if window.expires <= Instant::now()
                    || window.remaining == 0
                    || window.blocked.contains(&id)
                {
                    return false;
                }
                window.remaining -= 1;
            }
            _ => return false,
        }
        self.live.insert(conn.stable_id(), conn.weak_handle());
        true
    }
}

impl Policy {
    pub fn allow(&self, id: EndpointId) {
        self.0.lock().unwrap().paired.insert(id);
    }
    pub fn revoke(&self, id: EndpointId) {
        let mut rules = self.0.lock().unwrap();
        rules.paired.remove(&id);
        if let Some(window) = &mut rules.window {
            window.blocked.insert(id);
        }
        for conn in rules.active().into_iter().filter(|c| c.remote_id() == id) {
            conn.close(1u32.into(), b"revoked");
        }
    }
    pub fn window(&self, ttl: u32) {
        let mut rules = self.0.lock().unwrap();
        rules.close_pairs();
        if (1..=300).contains(&ttl) {
            rules.window = Some(Window {
                expires: Instant::now() + Duration::from_secs(ttl as u64),
                remaining: 5,
                blocked: HashSet::new(),
            });
        }
    }
    pub fn expire(&self) -> bool {
        let mut rules = self.0.lock().unwrap();
        if rules
            .window
            .as_ref()
            .is_some_and(|w| Instant::now() >= w.expires)
        {
            rules.close_pairs();
            true
        } else {
            false
        }
    }
    pub fn connected(&self) -> Vec<Connection> {
        self.0.lock().unwrap().active()
    }
}

impl EndpointHooks for Policy {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if self.0.lock().unwrap().admit(conn) {
            AfterHandshakeOutcome::Accept
        } else {
            AfterHandshakeOutcome::Reject {
                error_code: 1u32.into(),
                reason: b"unauthorized".to_vec(),
            }
        }
    }
}
