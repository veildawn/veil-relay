//! veild-owned, stdin configured sidecar. EOF is an unconditional shutdown.
mod manage;
mod policy;
mod transport;

use anyhow::{Result, ensure};
use futures::StreamExt;
use iroh::{Endpoint, SecretKey, Watcher};
use manage::{Job, Management};
use policy::Policy;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, mpsc},
    time::timeout,
};
use veil_link_proto::{
    self as wire,
    command::Operation as Op,
    event::Result as Output,
    management::{self as api, Action},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Events(mpsc::Sender<wire::Event>);
impl Events {
    fn emit(&self, id: u64, result: Output) -> Result<()> {
        self.0
            .try_send(wire::Event {
                id,
                result: Some(result),
            })
            .map_err(|_| anyhow::anyhow!("control_backpressure"))
    }
    fn error(&self, id: u64, code: &str) -> Result<()> {
        self.emit(id, Output::Error(code.to_owned()))
    }
}

struct Session {
    endpoint: Endpoint,
    policy: Policy,
    events: Events,
    window_revision: u64,
    queue: mpsc::Sender<Job>,
}

impl Session {
    fn command(&mut self, cmd: wire::Command) -> Result<()> {
        let id = cmd.id;
        ensure!(id != 0, "missing_id");
        match cmd.operation {
            Some(Op::Allow(value)) => self.policy.allow(api::parse_id(&value)?),
            Some(Op::Revoke(value)) => self.policy.revoke(api::parse_id(&value)?),
            Some(Op::Window(window)) => {
                let ttl = window.ttl_seconds;
                ensure!(ttl <= 300, "invalid_window");
                self.window_revision += 1;
                self.policy.window(0);
                if ttl > 0 && !window.ticket_relay.is_empty() {
                    self.queue
                        .try_send(Job {
                            id,
                            origin: api::origin(&window.ticket_relay)?,
                            action: Action::Ticket { ttl_seconds: ttl },
                            window: Some(self.window_revision),
                        })
                        .map_err(|_| anyhow::anyhow!("busy"))?;
                    return Ok(());
                }
                self.policy.window(ttl);
                return self.events.emit(id, Output::WindowOpen(ttl != 0));
            }
            Some(Op::Manage(command)) => {
                self.queue
                    .try_send(Job::management(id, command)?)
                    .map_err(|_| anyhow::anyhow!("busy"))?;
                return Ok(());
            }
            Some(Op::Status(true)) => {
                for event in transport::relay_events(&self.endpoint) {
                    self.events.emit(0, event)?;
                }
                for conn in self.policy.connected() {
                    self.events.emit(0, transport::peer(&conn, true))?;
                }
                return self.events.emit(id, transport::ready(&self.endpoint));
            }
            _ => anyhow::bail!("invalid_command"),
        }
        self.events.emit(id, Output::Ok(true))
    }

    fn completion(&self, job: Job, reply: Result<api::Reply, &'static str>) -> Result<()> {
        let id = job.id;
        let reply = match reply {
            Ok(reply) => reply,
            Err(code) => return self.events.error(id, code),
        };
        if let Some(revision) = job.window {
            if revision != self.window_revision {
                return self.events.error(id, "window_cancelled");
            }
            let (Some(token), Some(expires_at)) = (reply.ticket, reply.expires_at) else {
                return self.events.error(id, "invalid_ticket");
            };
            let remaining = expires_at.saturating_sub(api::now());
            let Action::Ticket { ttl_seconds } = job.action else {
                unreachable!()
            };
            if remaining < 1 || token.is_empty() || token.len() > 256 {
                return self.events.error(id, "invalid_ticket");
            }
            // Never trust a relay to extend a host-authorized window.
            self.policy.window(remaining.min(ttl_seconds as i64) as u32);
            self.events.emit(
                id,
                Output::Ticket(wire::Ticket {
                    url: job.origin,
                    token,
                    expires_at,
                }),
            )
        } else {
            self.events.emit(id, Output::Ok(true))
        }
    }
}

async fn run() -> Result<()> {
    let mut stdin = tokio::io::stdin();
    let first: wire::Command = wire::read(&mut stdin).await?;
    ensure!(first.id != 0, "missing_id");
    let Some(Op::Configure(config)) = first.operation else {
        anyhow::bail!("configure_first")
    };
    let raw = Zeroizing::new(config.secret_key);
    let key = SecretKey::from_bytes(raw.as_slice().try_into()?);
    drop(raw);
    let socket = PathBuf::from(config.socket);
    transport::check_socket(&socket, false)?;
    let policy = Policy::default();
    for id in config.allowed {
        policy.allow(api::parse_id(&id)?);
    }
    let (endpoint, origins) = transport::bind(key.clone(), policy.clone(), config.relays).await?;
    let manager = Management::new(key, origins)?;
    let (events, mut output) = mpsc::channel::<wire::Event>(128);
    let events = Events(events);
    let mut writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(event) = output.recv().await {
            wire::write(&mut stdout, &event).await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    events.emit(first.id, transport::ready(&endpoint))?;

    // An in-flight HTTP request must not prevent local revocation or shutdown.
    // A single FIFO worker preserves management ordering across commands.
    let (queue, mut jobs) = mpsc::channel::<Job>(16);
    let (done, mut replies) = mpsc::channel(16);
    let worker = tokio::spawn(async move {
        while let Some(job) = jobs.recv().await {
            let result = manager.run(&job).await;
            if done.send((job, result)).await.is_err() {
                break;
            }
        }
    });
    let (input, mut commands) = mpsc::channel::<wire::Command>(16);
    tokio::spawn(async move {
        // read_exact isn't cancellation-safe inside select!.
        while let Ok(command) = wire::read(&mut stdin).await {
            if input.send(command).await.is_err() {
                break;
            }
        }
    });
    let capacity = Arc::new(Semaphore::new(32));
    let mut session = Session {
        endpoint: endpoint.clone(),
        policy: policy.clone(),
        events: events.clone(),
        window_revision: 0,
        queue,
    };
    let mut addresses = endpoint.watch_addr().stream();
    let mut relays = endpoint.home_relay_status().stream();
    let mut previous_relays = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! {
            _=&mut writer=>break,
            cmd=commands.recv()=>{
                let Some(cmd)=cmd else {break};
                let id=cmd.id;
                if session.command(cmd).is_err(){events.error(id,"invalid_command")?;}
            }
            reply=replies.recv()=>{
                let Some((job,result))=reply else{break};
                session.completion(job,result)?;
            }
            _=tick.tick()=>if policy.expire(){events.emit(0,Output::WindowOpen(false))?;},
            event=addresses.next()=>{
                if event.is_none(){break}
                events.emit(0,transport::ready(&endpoint))?;
            }
            event=relays.next()=>{
                let Some(current) = event else { break };
                // A network change can remove the home relay altogether. Clear
                // its old connected state even when the new list is empty.
                for url in previous_relays.drain(..) {
                    if !current.iter().any(|r| r.url() == &url) {
                        events.emit(0, Output::Relay(wire::RelayState {
                            url: api::origin(&url.to_string())?,
                            connected: false,
                            reason: "unavailable".into(),
                        }))?;
                    }
                }
                previous_relays.extend(current.iter().map(|r| r.url().clone()));
                for event in transport::relay_events(&endpoint){events.emit(0,event)?;}
            }
            incoming=endpoint.accept()=>{
                let Some(incoming)=incoming else {break};
                let Ok(permit)=capacity.clone().try_acquire_owned() else {incoming.refuse();continue};
                let socket=socket.clone();
                let events=events.clone();
                tokio::spawn(async move{
                    let _permit=permit;
                    if let Ok(Ok(conn))=timeout(Duration::from_secs(10),async {incoming.await}).await
                        && transport::handle(conn,&socket,events.clone()).await.is_err() {
                        let _=events.error(0,"bridge_failed");
                    }
                });
            }
        }
    }
    worker.abort();
    endpoint.close().await;
    Ok(())
}

#[tokio::main]
async fn main() {
    let _ = iroh_relay::tls::default_provider()
        .as_ref()
        .clone()
        .install_default();
    // Never echo a control message, private key, token, or raw upstream error.
    let code = if run().await.is_ok() {
        0
    } else {
        eprintln!(r#"{{"event":"link_failed"}}"#);
        1
    };
    // The stdin blocking task cannot be interrupted if the parent stops reading.
    std::process::exit(code);
}
