//! One bounded latest-value stream per signed batch. Traffic for an unrelated
//! endpoint never wakes a subscriber or causes a database query.
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

pub type Snapshot = BTreeMap<String, bool>;

struct Listener {
    device: Arc<str>,
    tx: watch::Sender<Snapshot>,
}

#[derive(Default)]
struct Index {
    connections: HashMap<String, usize>,
    listeners: HashMap<String, Vec<Listener>>,
}

#[derive(Clone, Default)]
pub struct Presence(Arc<Mutex<Index>>);

pub struct Subscription {
    hub: Presence,
    hosts: Vec<String>,
    tx: watch::Sender<Snapshot>,
    pub updates: watch::Receiver<Snapshot>,
}

impl Presence {
    pub fn subscribe(&self, device: String, hosts: Vec<String>) -> Subscription {
        let mut index = self.0.lock().unwrap();
        let snapshot = hosts
            .iter()
            .map(|host| (host.clone(), index.connections.contains_key(host)))
            .collect();
        let (tx, updates) = watch::channel(snapshot);
        let device: Arc<str> = device.into();
        for host in &hosts {
            index
                .listeners
                .entry(host.clone())
                .or_default()
                .push(Listener {
                    device: device.clone(),
                    tx: tx.clone(),
                });
        }
        Subscription {
            hub: self.clone(),
            hosts,
            tx,
            updates,
        }
    }

    pub fn connection(&self, host: String, online: bool) {
        let mut index = self.0.lock().unwrap();
        if online {
            let count = index.connections.entry(host.clone()).or_default();
            *count += 1;
            if *count != 1 {
                return;
            }
        } else {
            let Some(count) = index.connections.get_mut(&host) else {
                return;
            };
            *count -= 1;
            if *count != 0 {
                return;
            }
            index.connections.remove(&host);
        }
        if let Some(listeners) = index.listeners.get(&host) {
            for listener in listeners {
                listener.tx.send_modify(|states| {
                    states.insert(host.clone(), online);
                });
            }
        }
    }

    pub fn unlink(&self, host: &str, device: Option<&str>) {
        let mut index = self.0.lock().unwrap();
        if let Some(listeners) = index.listeners.get_mut(host) {
            listeners.retain(|listener| {
                if device.is_some_and(|d| d != listener.device.as_ref()) {
                    return true;
                }
                listener.tx.send_modify(|states| {
                    states.remove(host);
                });
                false
            });
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut index = self.hub.0.lock().unwrap();
        for host in &self.hosts {
            if let Some(listeners) = index.listeners.get_mut(host) {
                listeners.retain(|listener| !listener.tx.same_channel(&self.tx));
                if listeners.is_empty() {
                    index.listeners.remove(host);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_connections_and_scoped_removal() {
        let hub = Presence::default();
        let mut a = hub.subscribe("alice".into(), vec!["mac".into()]);
        let mut b = hub.subscribe("bob".into(), vec!["mac".into()]);
        hub.connection("mac".into(), true);
        assert!(a.updates.borrow_and_update()["mac"]);
        assert!(b.updates.borrow_and_update()["mac"]);
        hub.connection("other".into(), true);
        hub.connection("mac".into(), true);
        hub.connection("mac".into(), false);
        assert!(!a.updates.has_changed().unwrap());
        hub.unlink("mac", Some("alice"));
        assert!(a.updates.borrow_and_update().is_empty());
        assert!(!b.updates.has_changed().unwrap());
        hub.connection("mac".into(), false);
        assert!(!a.updates.has_changed().unwrap());
        assert!(!b.updates.borrow_and_update()["mac"]);
        drop((a, b));
        assert!(hub.0.lock().unwrap().listeners.is_empty());
    }
}
