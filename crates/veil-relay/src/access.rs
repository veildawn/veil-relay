use crate::presence::{Presence, Subscription};
use crate::registry::{Grant, Mutation, Registry};
use anyhow::Result;
use iroh_base::EndpointId;
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId, clients::Clients};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use subtle::ConstantTimeEq;
use veil_link_proto::management::{Reply, digest, now, parse_id};

pub enum Mode {
    Registry(Registry),
    Shared([u8; 32]),
}

struct Session {
    id: EndpointId,
    expires: Option<i64>,
    revoked: bool,
    live: bool,
}

struct State {
    mode: Mutex<Mode>,
    sessions: Mutex<HashMap<ConnectionId, Session>>,
    presence: Presence,
    denied: [AtomicU64; 3],
}

#[derive(Clone)]
pub struct Gate(Arc<State>);
impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Gate")
    }
}

impl Gate {
    pub fn new(mode: Mode) -> Self {
        Self(Arc::new(State {
            mode: Mutex::new(mode),
            sessions: Mutex::default(),
            presence: Presence::default(),
            denied: Default::default(),
        }))
    }

    // The state lock is acquired before the sessions lock. Never call back into
    // iroh while holding the latter: a callback can remove the same session.
    pub fn registry<T>(&self, f: impl FnOnce(&mut Registry) -> Result<T>) -> Result<T> {
        match &mut *self.0.mode.lock().unwrap() {
            Mode::Registry(db) => f(db),
            _ => anyhow::bail!("registry_disabled"),
        }
    }

    pub fn subscribe(&self, signed: veil_link_proto::management::Signed) -> Result<Subscription> {
        // Serialize the grant check and subscription with remove/unregister.
        self.registry(|db| {
            let (device, hosts) = db.presence(signed, now())?;
            Ok(self.0.presence.subscribe(device, hosts))
        })
    }

    pub fn mutate(
        &self,
        clients: &Clients,
        op: impl FnOnce(&mut Registry) -> Result<Mutation>,
    ) -> Result<Reply> {
        self.registry(|db| {
            let result = op(db)?;
            if let Some((host, device)) = result.unlink {
                self.0.presence.unlink(&host, device.as_deref());
            }
            let affected = result
                .disconnect
                .iter()
                .map(|id| parse_id(id))
                .collect::<Result<HashSet<_>>>()?;
            for session in self.0.sessions.lock().unwrap().values_mut() {
                if affected.contains(&session.id) {
                    session.revoked = true;
                    if session.live {
                        session.live = false;
                        self.0.presence.connection(session.id.to_string(), false);
                    }
                }
            }
            for id in affected {
                clients.disconnect(id, None);
            }
            Ok(result.reply)
        })
    }

    pub fn sweep(&self, clients: &Clients, clock: i64) -> Result<()> {
        let mut mode = self.0.mode.lock().unwrap();
        let Mode::Registry(db) = &mut *mode else {
            return Ok(());
        };
        let mut drop_ids = Vec::new();
        let mut check_ids = Vec::new();
        for (&cid, session) in self.0.sessions.lock().unwrap().iter() {
            if session.revoked {
                drop_ids.push((cid, session.id));
            } else if session.expires.is_some_and(|e| e <= clock) {
                check_ids.push((cid, session.id));
            }
        }
        for (cid, id) in check_ids {
            if db.permanent(&id.to_string()).unwrap_or(false) {
                if let Some(s) = self.0.sessions.lock().unwrap().get_mut(&cid) {
                    s.expires = None;
                }
            } else {
                drop_ids.push((cid, id));
            }
        }
        // Retry by connection ID to close the race between auth and iroh's
        // registration. Do not close a fresh connection with another grant.
        for (cid, id) in drop_ids {
            clients.disconnect(id, Some(cid));
        }
        db.sweep(clock)
    }

    pub fn online(&self) -> HashSet<String> {
        self.0
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.live)
            .map(|s| s.id.to_string())
            .collect()
    }
    pub fn denied(&self) -> [u64; 3] {
        self.0.denied.each_ref().map(|c| c.load(Relaxed))
    }

    fn admit(&self, id: EndpointId, cid: ConnectionId, token: Option<String>) -> Result<Access> {
        let mut mode = self.0.mode.lock().unwrap();
        let expires = match &mut *mode {
            Mode::Shared(expected) => {
                if !token.is_some_and(|t| bool::from(digest(t).ct_eq(expected))) {
                    return Ok(self.deny(0, "invalid_token"));
                }
                None
            }
            Mode::Registry(db) => match db.admit(&id.to_string(), token.as_deref(), now())? {
                None => return Ok(self.deny(1, "not_registered")),
                Some(Grant::Permanent) => None,
                Some(Grant::Ticket(exp)) => Some(exp),
            },
        };
        self.0.sessions.lock().unwrap().insert(
            cid,
            Session {
                id,
                expires,
                revoked: false,
                live: false,
            },
        );
        Ok(Access::Allow)
    }

    fn deny(&self, index: usize, reason: &str) -> Access {
        self.0.denied[index].fetch_add(1, Relaxed);
        Access::Deny {
            reason: Some(reason.into()),
        }
    }
}

// spawn_blocking can outlive a timed-out iroh handshake. Keep the session
// provisional until iroh receives Access::Allow and installs its own guard.
struct Provisional {
    gate: Gate,
    id: ConnectionId,
    handed_off: bool,
}

impl Drop for Provisional {
    fn drop(&mut self) {
        if !self.handed_off {
            self.gate.0.sessions.lock().unwrap().remove(&self.id);
        }
    }
}

impl AccessControl for Gate {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let gate = self.clone();
        let (id, cid, token) = (
            request.endpoint_id(),
            request.connection_id(),
            request.auth_token(),
        );
        match tokio::task::spawn_blocking(move || {
            let decision = gate.admit(id, cid, token)?;
            let guard = Provisional {
                gate,
                id: cid,
                handed_off: false,
            };
            Ok::<_, anyhow::Error>((decision, guard))
        })
        .await
        {
            Ok(Ok((decision, mut guard))) => {
                if let Some(session) = self.0.sessions.lock().unwrap().get_mut(&cid)
                    && !session.revoked
                {
                    session.live = true;
                    self.0.presence.connection(session.id.to_string(), true);
                }
                guard.handed_off = true;
                decision
            }
            _ => self.deny(2, "unavailable"),
        }
    }
    fn on_disconnect(&self, _id: EndpointId, cid: ConnectionId) {
        if let Some(session) = self.0.sessions.lock().unwrap().remove(&cid)
            && session.live
        {
            self.0.presence.connection(session.id.to_string(), false);
        }
    }
}
