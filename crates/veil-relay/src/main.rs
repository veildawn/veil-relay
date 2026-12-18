//! Self-hosted Veil relay. Administrative operations use a private Unix
//! socket, never an HTTP admin route.
mod access;
mod config;
mod presence;
mod registry;
mod service;
mod tls;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use config::Config;
use iroh_relay::server::{QuicConfig, Server, ServerConfig};
use serde::{Deserialize, Serialize};
use service::{Port, State};
use std::{
    fs::{self, File},
    os::unix::fs::FileTypeExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};
use veil_link_proto::management::now;

#[derive(Parser)]
#[command(version)]
struct Cli {
    #[arg(long, default_value = "relay.toml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    action: Option<Admin>,
}

#[derive(Serialize, Deserialize, Subcommand)]
enum Admin {
    /// Run the foreground server (default).
    Serve,
    /// Issue a one-time code, valid for 15 minutes.
    Invite {
        #[arg(long)]
        name: String,
    },
    /// List registered hosts and online status.
    Hosts,
    /// Revoke a host and disconnect its endpoints.
    Remove { id: String },
    /// Show live counters and certificate expiry.
    Status,
}

impl Admin {
    fn run(self, state: &State) -> Result<String> {
        match self {
            Self::Invite { name } => state
                .gate
                .registry(|db| db.invite(&name, &state.origin, now())),
            Self::Hosts => {
                let online = state.gate.online();
                let hosts = state.gate.registry(|db| db.hosts())?;
                let rows=hosts.into_iter().map(|(id,name,devices)|{
                    serde_json::json!({"id":id,"name":name,"devices":devices,"online":online.contains(&id)})
                }).collect::<Vec<_>>();
                Ok(serde_json::to_string_pretty(&rows)?)
            }
            Self::Remove { id } => {
                state
                    .gate
                    .mutate(state.relay.clients(), |db| db.remove_host(&id))?;
                Ok("removed".to_owned())
            }
            Self::Status => Ok(state.metrics_text()),
            Self::Serve => anyhow::bail!("unsupported"),
        }
    }
}

async fn admin(server: UnixListener, state: Arc<State>) -> Result<()> {
    loop {
        let (mut io, _) = server.accept().await?;
        if io.peer_cred()?.uid() != nix::unistd::geteuid().as_raw() {
            continue;
        }
        let state = state.clone();
        let _ = timeout(Duration::from_secs(5), async move {
            let n = io.read_u32().await? as usize;
            ensure!(n <= 4096, "too_large");
            let mut data = vec![0; n];
            io.read_exact(&mut data).await?;
            let cmd: Admin = serde_json::from_slice(&data)?;
            let response = tokio::task::spawn_blocking(move || cmd.run(&state)).await?;
            let (status, text) = match response {
                Ok(v) => (0, v),
                Err(_) => (
                    1,
                    "operation failed; check registry mode, host ID or name".to_owned(),
                ),
            };
            io.write_u8(status).await?;
            io.write_all(text.as_bytes()).await?;
            io.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    }
}

async fn serve(config: Config) -> Result<()> {
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(config.data_dir.join("server.lock"))?;
    lock.try_lock()
        .map_err(|_| anyhow::anyhow!("another server owns data_dir"))?;
    let path = config.data_dir.join("admin.sock");
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(meta.file_type().is_socket(), "admin.sock is not a socket");
        fs::remove_file(&path)?;
    }
    let admin_socket = UnixListener::bind(&path)?;
    let listener = TcpListener::bind(config.listen.https).await?;
    let state = State::new(&config)?;
    let mut tasks = JoinSet::new();
    tasks.spawn(admin(admin_socket, state.clone()));
    tasks.spawn(state.clone().sweep());
    tasks.spawn(state.clone().serve(listener, Port::Https));
    if let Some(addr) = config.listen.http {
        tasks.spawn(
            state
                .clone()
                .serve(TcpListener::bind(addr).await?, Port::Probe),
        );
    }
    if let Some(addr) = config.listen.metrics {
        tasks.spawn(
            state
                .clone()
                .serve(TcpListener::bind(addr).await?, Port::Metrics),
        );
    }
    if let Some(addr) = config.listen.quic {
        let mut qad = QuicConfig::new(addr);
        qad.server_config = Some((*state.tls.config).clone());
        let mut server = ServerConfig::default();
        server.quic = Some(qad);
        let mut discovery = Server::spawn(server).await?;
        tasks.spawn(async move {
            discovery.join().await??;
            Ok(())
        });
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    eprintln!(r#"{{"event":"ready","origin":"{}"}}"#, state.origin);
    tokio::select! {
        _=tokio::signal::ctrl_c()=>{},
        _=term.recv()=>{},
        result=tasks.join_next()=>{
            result.expect("task set not empty")??;
            anyhow::bail!("service terminated unexpectedly");
        },
    }
    tasks.shutdown().await;
    state.relay.clients().shutdown().await;
    fs::remove_file(path)?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = iroh_relay::tls::default_provider()
        .as_ref()
        .clone()
        .install_default();
    let args = Cli::parse();
    let config = Config::read(&args.config)?;
    config.private_dir()?;
    let action = args.action.unwrap_or(Admin::Serve);
    if matches!(action, Admin::Serve) {
        return serve(config).await;
    }
    timeout(Duration::from_secs(10), async {
        let mut io = UnixStream::connect(config.data_dir.join("admin.sock")).await?;
        ensure!(
            io.peer_cred()?.uid() == nix::unistd::geteuid().as_raw(),
            "unexpected server UID"
        );
        let bytes = serde_json::to_vec(&action)?;
        io.write_u32(bytes.len() as u32).await?;
        io.write_all(&bytes).await?;
        let status = io.read_u8().await?;
        let mut text = String::new();
        io.read_to_string(&mut text).await?;
        ensure!(status == 0, "{text}");
        println!("{}", text.trim_end());
        Ok(())
    })
    .await?
}
