use crate::{Events, policy::Policy};
use anyhow::{Result, ensure};
use futures::StreamExt;
use iroh::{
    Endpoint, RelayConfig, RelayMode, SecretKey, Watcher,
    endpoint::{Connection, QuicTransportConfig, presets::Minimal},
};
use iroh_relay::RelayQuicConfig;
use std::{
    collections::HashSet,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    time::Duration,
};
use tokio::{io, net::UnixStream, time::timeout};
use veil_link_proto::{self as wire, PAIR, VP, event::Result as Output, management as api};

pub fn check_socket(path: &Path, exists: bool) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path.ends_with("run/veild-link.sock")
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        "invalid_socket"
    );
    let parent = path.parent().expect("path suffix");
    let dir = parent.symlink_metadata()?;
    let uid = nix::unistd::geteuid().as_raw();
    ensure!(
        dir.is_dir() && dir.uid() == uid && dir.mode() & 0o077 == 0,
        "unsafe_run_directory"
    );
    if exists || path.try_exists()? {
        let socket = path.symlink_metadata()?;
        ensure!(
            socket.file_type().is_socket() && socket.uid() == uid,
            "invalid_socket"
        );
    }
    Ok(())
}

pub async fn bind(
    key: SecretKey,
    policy: Policy,
    relays: Vec<wire::Relay>,
) -> Result<(Endpoint, HashSet<String>)> {
    let mut list = Vec::new();
    let mut origins = HashSet::new();
    for relay in relays {
        let url = api::origin(&relay.url)?;
        ensure!(origins.insert(url.clone()), "duplicate_relay");
        let port = u16::try_from(relay.quic_port)?;
        let mut config = RelayConfig::new(
            url.parse()?,
            (port != 0).then(|| RelayQuicConfig::new(port)),
        );
        if !relay.token.is_empty() {
            config = config.with_auth_token(relay.token);
        }
        list.push(config);
    }
    let mode = if list.is_empty() {
        RelayMode::Disabled
    } else {
        RelayMode::Custom(list.into_iter().collect())
    };
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .send_window(8 * 1024 * 1024)
        .keep_alive_interval(Duration::from_secs(5))
        .build();
    let endpoint = Endpoint::builder(Minimal)
        .secret_key(key)
        .hooks(policy)
        .relay_mode(mode)
        .alpns(vec![PAIR.to_vec(), VP.to_vec()])
        .transport_config(transport)
        .bind()
        .await?;
    Ok((endpoint, origins))
}

pub fn ready(endpoint: &Endpoint) -> Output {
    Output::Ready(wire::Ready {
        host_id: endpoint.id().to_string(),
        bound: endpoint
            .bound_sockets()
            .iter()
            .map(ToString::to_string)
            .collect(),
        addresses: endpoint
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect(),
    })
}

pub fn relay_events(endpoint: &Endpoint) -> Vec<Output> {
    endpoint
        .home_relay_status()
        .get()
        .into_iter()
        .map(|status| {
            // Do not reflect arbitrary text supplied by an untrusted relay.
            let reason = if status.auth_denied_reason().is_some() {
                "access_denied"
            } else if status.is_protocol_incompatible() {
                "protocol_incompatible"
            } else if status.last_error().is_some() {
                "unavailable"
            } else {
                ""
            };
            Output::Relay(wire::RelayState {
                url: api::origin(&status.url().to_string()).unwrap_or_default(),
                connected: status.is_connected(),
                reason: reason.to_owned(),
            })
        })
        .collect()
}

fn path_kind(conn: &Connection) -> &'static str {
    match conn.paths().iter().find(|p| p.is_selected()) {
        Some(p) if p.is_relay() => "relay",
        Some(p) if p.is_ip() => "direct",
        _ => "unknown",
    }
}

pub fn peer(conn: &Connection, connected: bool) -> Output {
    Output::Peer(wire::Peer {
        endpoint_id: conn.remote_id().to_string(),
        alpn: String::from_utf8_lossy(conn.alpn()).into_owned(),
        path: path_kind(conn).into(),
        connected,
        connection_id: conn.stable_id() as u64,
    })
}

async fn bridge(conn: &Connection, socket: &Path) -> Result<()> {
    let (send, recv) = timeout(Duration::from_secs(10), conn.accept_bi()).await??;
    check_socket(socket, true)?;
    let mut local = timeout(Duration::from_secs(3), UnixStream::connect(socket)).await??;
    ensure!(
        local.peer_cred()?.uid() == nix::unistd::geteuid().as_raw(),
        "wrong_uid"
    );
    ensure!(conn.close_reason().is_none(), "closed");
    wire::write(
        &mut local,
        &wire::StreamHeader {
            endpoint_id: conn.remote_id().to_string(),
            alpn: String::from_utf8_lossy(conn.alpn()).into_owned(),
            path: path_kind(conn).into(),
        },
    )
    .await?;
    // There is no socket path or target selection on the network side. VP
    // framing, authorization and budgets are exclusively owned by veild.
    let mut stream = io::join(recv, send);
    io::copy_bidirectional(&mut stream, &mut local).await?;
    Ok(())
}

pub async fn handle(conn: Connection, socket: &Path, events: Events) -> Result<()> {
    events.emit(0, peer(&conn, true))?;
    let mut path = path_kind(&conn);
    let mut paths = conn.paths_stream();
    let forward = bridge(&conn, socket);
    tokio::pin!(forward);
    let result = loop {
        tokio::select! {
            biased;
            _=conn.closed()=>break Ok(()),
            result=&mut forward=>break result,
            next=paths.next()=>{
                if next.is_none(){break Ok(())}
                let new=path_kind(&conn);
                if path!=new {path=new;events.emit(0,peer(&conn,true))?;}
            }
        }
    };
    conn.close(0u32.into(), b"end");
    events.emit(0, peer(&conn, false))?;
    result
}
