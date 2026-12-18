//! A temporary, private fake veild accepts only authenticated sidecar headers.
//! No GUI, production socket, external relay, shell, or user data is involved.
use anyhow::{Result, ensure};
use iroh::{
    Endpoint, EndpointAddr, RelayMode, SecretKey,
    endpoint::{Connection, presets::Minimal},
};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    process::{Child, Command},
    time::timeout,
};
use veil_link_proto::{self as wire, command::Operation as Op, event::Result as Output};
const WAIT: Duration = Duration::from_secs(6);

async fn send(child: &mut Child, id: u64, operation: Op) -> Result<Output> {
    wire::write(
        child.stdin.as_mut().unwrap(),
        &wire::Command {
            id,
            operation: Some(operation),
        },
    )
    .await?;
    timeout(WAIT, async {
        loop {
            let event: wire::Event = wire::read(child.stdout.as_mut().unwrap()).await?;
            if event.id == id {
                return Ok(event.result.unwrap());
            }
        }
    })
    .await?
}

async fn dial(phone: &Endpoint, addr: &EndpointAddr, alpn: &[u8]) -> Result<Connection> {
    Ok(timeout(WAIT, phone.connect(addr.clone(), alpn)).await??)
}

async fn denied(
    phone: &Endpoint,
    addr: &EndpointAddr,
    alpn: &[u8],
    local: &UnixListener,
) -> Result<()> {
    if let Ok(conn) = timeout(WAIT, phone.connect(addr.clone(), alpn)).await? {
        if let Ok((mut tx, _)) = conn.open_bi().await {
            let _ = tx.write_all(b"denied").await;
        }
        timeout(WAIT, conn.closed()).await?;
    }
    assert!(
        timeout(Duration::from_millis(120), local.accept())
            .await
            .is_err(),
        "unauthorized stream reached veild"
    );
    Ok(())
}

#[tokio::test]
async fn default_deny_window_bridge_revoke_and_eof() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let run = dir.path().join("run");
    fs::create_dir(&run)?;
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700))?;
    let path = run.join("veild-link.sock");
    let local = UnixListener::bind(&path)?;
    let host = SecretKey::generate();
    let mut child = Command::new(env!("CARGO_BIN_EXE_veil-link"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let config = wire::Configure {
        secret_key: host.to_bytes().to_vec(),
        socket: path.display().to_string(),
        ..Default::default()
    };
    let Output::Ready(ready) = send(&mut child, 1, Op::Configure(config)).await? else {
        anyhow::bail!("expected ready")
    };
    assert_eq!(ready.host_id, host.public().to_string());
    let port = ready
        .bound
        .iter()
        .filter_map(|a| a.parse::<SocketAddr>().ok())
        .find(|a| a.is_ipv4())
        .unwrap()
        .port();
    let addr = EndpointAddr::new(host.public()).with_ip_addr((Ipv4Addr::LOCALHOST, port).into());
    let phone = Endpoint::builder(Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let id = phone.id().to_string();
    denied(&phone, &addr, wire::VP, &local).await?;
    denied(&phone, &addr, wire::PAIR, &local).await?;
    let window = Op::Window(wire::Window {
        ttl_seconds: 30,
        ..Default::default()
    });
    assert!(matches!(
        send(&mut child, 2, window).await?,
        Output::WindowOpen(true)
    ));
    let pair = dial(&phone, &addr, wire::PAIR).await?;
    let (mut pair_tx, _pair_rx) = pair.open_bi().await?;
    pair_tx.write_all(b"sample").await?;
    let (mut local_pair, _) = timeout(WAIT, local.accept()).await??;
    let hdr: wire::StreamHeader = timeout(WAIT, wire::read(&mut local_pair)).await??;
    assert_eq!(hdr.alpn.as_bytes(), wire::PAIR);
    assert_eq!(hdr.endpoint_id, id);
    let mut data = [0; 6];
    timeout(WAIT, local_pair.read_exact(&mut data)).await??;
    assert_eq!(&data, b"sample");
    assert!(matches!(
        send(&mut child, 3, Op::Window(wire::Window::default())).await?,
        Output::WindowOpen(false)
    ));
    timeout(WAIT, pair.closed()).await?;
    assert!(matches!(
        send(&mut child, 4, Op::Allow(id.clone())).await?,
        Output::Ok(true)
    ));
    // An allow-list entry never re-opens the distinct pairing protocol.
    denied(&phone, &addr, wire::PAIR, &local).await?;
    let vp = dial(&phone, &addr, wire::VP).await?;
    let (mut tx, mut rx) = vp.open_bi().await?;
    tx.write_all(b"\x00\x00\x00\x02\xff\x01").await?;
    let (mut socket, _) = timeout(WAIT, local.accept()).await??;
    let hdr: wire::StreamHeader = timeout(WAIT, wire::read(&mut socket)).await??;
    assert_eq!(hdr.endpoint_id, id);
    assert_eq!(hdr.alpn.as_bytes(), wire::VP);
    ensure!(hdr.path == "direct" || hdr.path == "unknown");
    timeout(WAIT, socket.read_exact(&mut data)).await??;
    assert_eq!(data, [0, 0, 0, 2, 255, 1]);
    socket.write_all(b"opaque").await?;
    timeout(WAIT, rx.read_exact(&mut data)).await??;
    assert_eq!(&data, b"opaque");
    let second = dial(&phone, &addr, wire::VP).await?;
    let (mut second_tx, _second_rx) = second.open_bi().await?;
    second_tx.write_all(b"second").await?;
    let (mut socket2, _) = timeout(WAIT, local.accept()).await??;
    let _: wire::StreamHeader = timeout(WAIT, wire::read(&mut socket2)).await??;
    denied(&phone, &addr, wire::VP, &local).await?; // per-device limit
    assert!(matches!(
        send(&mut child, 5, Op::Revoke(id)).await?,
        Output::Ok(true)
    ));
    timeout(WAIT, vp.closed()).await?;
    timeout(WAIT, second.closed()).await?;
    denied(&phone, &addr, wire::VP, &local).await?;
    drop(child.stdin.take());
    assert!(timeout(WAIT, child.wait()).await??.success());
    phone.close().await;
    Ok(())
}

#[tokio::test]
async fn refuses_normal_daemon_socket_and_unsafe_parent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let run = dir.path().join("run");
    fs::create_dir(&run)?;
    for (name, mode) in [("veild.sock", 0o700), ("veild-link.sock", 0o755)] {
        fs::set_permissions(&run, fs::Permissions::from_mode(mode))?;
        let mut child = Command::new(env!("CARGO_BIN_EXE_veil-link"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let config = wire::Configure {
            secret_key: SecretKey::generate().to_bytes().to_vec(),
            socket: run.join(name).display().to_string(),
            ..Default::default()
        };
        wire::write(
            child.stdin.as_mut().unwrap(),
            &wire::Command {
                id: 1,
                operation: Some(Op::Configure(config)),
            },
        )
        .await?;
        assert!(!timeout(WAIT, child.wait()).await??.success());
    }
    Ok(())
}
