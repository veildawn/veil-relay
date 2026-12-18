//! All state changes are serialized by the owner. Only 256-bit capability
//! digests are persisted; a ticket never conveys a host's VP permission.
use anyhow::{Result, ensure};
use rusqlite::{Connection, params};
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::Path};
use veil_link_proto::management::{self as api, Action, Reply, Signed, digest, parse_id};

pub struct Registry(Connection);

#[derive(Default)]
pub struct Mutation {
    pub reply: Reply,
    pub disconnect: Vec<String>,
    pub unlink: Option<(String, Option<String>)>,
}

pub enum Grant {
    Permanent,
    Ticket(i64),
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

impl Registry {
    pub fn open(path: &Path) -> Result<Self> {
        // Never silently recreate a DB after an open error.
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let db = Connection::open(path)?;
        db.execute_batch(
            "
            PRAGMA foreign_keys=ON;
            PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS hosts(
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS devices(
                host TEXT REFERENCES hosts(id) ON DELETE CASCADE, id TEXT, created INTEGER NOT NULL,
                PRIMARY KEY(host,id)
            );
            CREATE INDEX IF NOT EXISTS devices_by_id ON devices(id);
            CREATE TABLE IF NOT EXISTS invites(
                hash BLOB PRIMARY KEY, name TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tickets(
                hash BLOB PRIMARY KEY, host TEXT REFERENCES hosts(id) ON DELETE CASCADE,
                expires INTEGER NOT NULL, bound TEXT
            );
            CREATE INDEX IF NOT EXISTS tickets_by_host ON tickets(host,bound);
            CREATE TABLE IF NOT EXISTS nonces(
                host TEXT, nonce TEXT, expires INTEGER NOT NULL, PRIMARY KEY(host,nonce)
            );
            CREATE INDEX IF NOT EXISTS nonces_by_time ON nonces(expires);
        ",
        )?;
        Ok(Self(db))
    }

    pub fn invite(&self, name: &str, origin: &str, now: i64) -> Result<String> {
        ensure!(valid_name(name), "invalid_name");
        let code = api::invite(origin);
        self.0.execute(
            "INSERT INTO invites VALUES (?1,?2,?3)",
            params![digest(&code), name, now + 900],
        )?;
        Ok(code)
    }

    pub fn hosts(&self) -> Result<Vec<(String, String, i64)>> {
        let mut stmt = self.0.prepare(
            "SELECT h.id,h.name,count(d.id) FROM hosts h
            LEFT JOIN devices d ON d.host=h.id GROUP BY h.id ORDER BY h.created,h.id",
        )?;
        Ok(stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn admit(&mut self, id: &str, token: Option<&str>, now: i64) -> Result<Option<Grant>> {
        let tx = self.0.transaction()?;
        let permanent: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?1)
            OR EXISTS(SELECT 1 FROM devices WHERE id=?1)",
            [id],
            |r| r.get(0),
        )?;
        if permanent {
            return Ok(Some(Grant::Permanent));
        }
        let Some(token) = token.filter(|t| t.len() == 43) else {
            return Ok(None);
        };
        let hash = digest(token);
        let changed = tx.execute(
            "UPDATE tickets SET bound=?1
            WHERE hash=?2 AND expires>?3 AND (bound IS NULL OR bound=?1)",
            params![id, hash, now],
        )?;
        if changed != 1 {
            return Ok(None);
        }
        let expires = tx.query_row("SELECT expires FROM tickets WHERE hash=?1", [hash], |r| {
            r.get(0)
        })?;
        tx.commit()?;
        Ok(Some(Grant::Ticket(expires)))
    }

    pub fn permanent(&self, id: &str) -> Result<bool> {
        Ok(self.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?1) OR EXISTS(
            SELECT 1 FROM devices WHERE id=?1)",
            [id],
            |r| r.get(0),
        )?)
    }

    pub fn sweep(&self, now: i64) -> Result<()> {
        self.0
            .execute("DELETE FROM tickets WHERE expires<=?1", [now])?;
        self.0
            .execute("DELETE FROM invites WHERE expires<=?1", [now])?;
        self.0
            .execute("DELETE FROM nonces WHERE expires<?1", [now])?;
        Ok(())
    }

    // The signer here is a phone. A temporary ticket or a different Mac's
    // device grant never authorizes a presence subscription.
    pub fn presence(&self, signed: Signed, now: i64) -> Result<(String, Vec<String>)> {
        let Action::Presence { hosts } = signed.action else {
            anyhow::bail!("wrong_operation")
        };
        ensure!((1..=48).contains(&hosts.len()), "invalid_batch");
        ensure!(signed.timestamp.abs_diff(now) <= api::SKEW, "stale");
        let device = signed.host;
        // A denied proof must not become usable after a later pairing.
        self.0.execute(
            "INSERT INTO nonces VALUES (?1,?2,?3)",
            params![device, signed.nonce, signed.timestamp + api::SKEW as i64],
        )?;
        let mut permitted = Vec::new();
        let mut query = self
            .0
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM devices WHERE host=?1 AND id=?2)")?;
        for host in hosts {
            parse_id(&host)?;
            if query.query_row(params![host, device], |r| r.get::<_, bool>(0))? {
                permitted.push(host);
            }
        }
        ensure!(!permitted.is_empty(), "denied");
        permitted.sort_unstable();
        permitted.dedup();
        Ok((device, permitted))
    }

    pub fn manage(&mut self, signed: Signed, origin: &str, now: i64) -> Result<Mutation> {
        let Signed {
            host,
            nonce,
            timestamp,
            action,
        } = signed;
        ensure!(timestamp.abs_diff(now) <= api::SKEW, "stale");
        // Consume the proof even if the operation later fails; a replay must
        // not succeed just because the registry has since changed.
        self.0.execute(
            "INSERT INTO nonces VALUES (?1,?2,?3)",
            params![host, nonce, timestamp + api::SKEW as i64],
        )?;
        if matches!(action, Action::Unregister) {
            return self.remove_host(&host);
        }
        let tx = self.0.transaction()?;
        let mut mutation = Mutation::default();
        if !matches!(action, Action::Register { .. }) {
            ensure!(
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM hosts WHERE id=?1)",
                    [&host],
                    |r| r.get::<_, bool>(0)
                )?,
                "unknown_host"
            );
        }
        match action {
            Action::Register { invite, name } => {
                api::check_invite(&invite, origin)?;
                let label: String = tx.query_row(
                    "DELETE FROM invites WHERE hash=?1 AND expires>?2 RETURNING name",
                    params![digest(invite), now],
                    |r| r.get(0),
                )?;
                let name = if name.is_empty() { label } else { name };
                ensure!(valid_name(&name), "invalid_name");
                tx.execute(
                    "INSERT INTO hosts VALUES (?1,?2,?3)",
                    params![host, name, now],
                )?;
            }
            Action::Ticket { ttl_seconds } => {
                ensure!((1..=300).contains(&ttl_seconds), "invalid_ttl");
                let expires = now + ttl_seconds as i64;
                let ticket = api::random_token();
                // Only one outstanding invitation window per host.
                mutation.disconnect = bound_tickets(&tx, &host)?;
                tx.execute("DELETE FROM tickets WHERE host=?1", [&host])?;
                tx.execute(
                    "INSERT INTO tickets VALUES (?1,?2,?3,NULL)",
                    params![digest(&ticket), host, expires],
                )?;
                mutation.reply = Reply {
                    ticket: Some(ticket),
                    expires_at: Some(expires),
                };
            }
            Action::Add { device } => {
                parse_id(&device)?;
                ensure!(device != host, "invalid_device");
                tx.execute(
                    "INSERT OR IGNORE INTO devices VALUES (?1,?2,?3)",
                    params![host, device, now],
                )?;
                tx.execute(
                    "DELETE FROM tickets WHERE host=?1 AND bound=?2",
                    params![host, device],
                )?;
            }
            Action::Remove { device } => {
                parse_id(&device)?;
                let count = tx.execute(
                    "DELETE FROM devices WHERE host=?1 AND id=?2",
                    params![host, device],
                )? + tx.execute(
                    "DELETE FROM tickets WHERE host=?1 AND bound=?2",
                    params![host, device],
                )?;
                if count > 0 {
                    mutation.unlink = Some((host, Some(device.clone())));
                    mutation.disconnect.push(device);
                }
            }
            Action::Presence { .. } => anyhow::bail!("wrong_operation"),
            Action::Unregister => unreachable!(),
        }
        tx.commit()?;
        Ok(mutation)
    }

    pub fn remove_host(&mut self, host: &str) -> Result<Mutation> {
        parse_id(host)?;
        let tx = self.0.transaction()?;
        let mut ids = bound_tickets(&tx, host)?;
        ids.push(host.to_owned());
        ids.extend(
            tx.prepare("SELECT id FROM devices WHERE host=?1")?
                .query_map([host], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
        ensure!(
            tx.execute("DELETE FROM hosts WHERE id=?1", [host])? == 1,
            "unknown_host"
        );
        tx.commit()?;
        Ok(Mutation {
            disconnect: ids,
            unlink: Some((host.to_owned(), None)),
            ..Default::default()
        })
    }
}

fn bound_tickets(db: &Connection, host: &str) -> Result<Vec<String>> {
    Ok(db
        .prepare("SELECT bound FROM tickets WHERE host=?1 AND bound IS NOT NULL")?
        .query_map([host], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;
    const URL: &str = "https://localhost/";
    fn id(n: u8) -> String {
        SecretKey::from_bytes(&[n; 32]).public().to_string()
    }
    fn signed(n: u8, action: Action) -> Signed {
        Signed {
            host: id(n),
            nonce: api::random_token(),
            timestamp: 100,
            action,
        }
    }
    fn register(db: &mut Registry, n: u8) {
        let invite = db.invite("office", URL, 100).unwrap();
        db.manage(
            signed(
                n,
                Action::Register {
                    invite: invite.clone(),
                    name: String::new(),
                },
            ),
            URL,
            100,
        )
        .unwrap();
        assert!(
            db.manage(
                signed(
                    n + 1,
                    Action::Register {
                        invite,
                        name: String::new()
                    }
                ),
                URL,
                100
            )
            .is_err()
        );
    }

    #[test]
    fn invite_replay_and_persistence() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("db");
        let mut db = Registry::open(&path)?;
        register(&mut db, 1);
        let request = || Signed {
            nonce: "same".into(),
            ..signed(1, Action::Ticket { ttl_seconds: 10 })
        };
        let t = db.manage(request(), URL, 100)?.reply.ticket.unwrap();
        drop(db);
        let mut db = Registry::open(&path)?;
        assert!(db.manage(request(), URL, 101).is_err());
        assert!(db.admit(&id(3), Some(&t), 101)?.is_some());
        assert!(db.admit(&id(4), Some(&t), 102)?.is_none());
        assert!(db.admit(&id(3), None, 103)?.is_none());
        assert!(db.admit(&id(3), Some(&t), 110)?.is_none());
        assert!(
            !std::fs::read(path)?
                .windows(t.len())
                .any(|s| s == t.as_bytes())
        );
        Ok(())
    }

    #[test]
    fn endpoint_revoke_preserves_unrelated_host_grants() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut db = Registry::open(&temp.path().join("db"))?;
        register(&mut db, 1);
        register(&mut db, 2);
        let device = id(3);
        assert!(
            db.manage(
                signed(
                    4,
                    Action::Add {
                        device: device.clone()
                    }
                ),
                URL,
                100
            )
            .is_err()
        );
        for host in [1, 2] {
            db.manage(
                signed(
                    host,
                    Action::Add {
                        device: device.clone(),
                    },
                ),
                URL,
                100,
            )?;
        }
        let removed = db.manage(
            signed(
                1,
                Action::Remove {
                    device: device.clone(),
                },
            ),
            URL,
            100,
        )?;
        assert_eq!(removed.disconnect.as_slice(), std::slice::from_ref(&device));
        assert!(db.permanent(&device)?);
        db.remove_host(&id(2))?;
        assert!(!db.permanent(&device)?);
        assert!(db.permanent(&id(1))?);
        Ok(())
    }
}
