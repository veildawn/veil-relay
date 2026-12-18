//! Spawn the real binary with a new private DB and ephemeral test CA.
//! Every request is to 127.0.0.1. No ACME account, DNS or external fixtures.
use anyhow::{Context, Result, ensure};
use futures::{SinkExt, StreamExt};
use iroh::dns::DnsResolver;
use iroh_base::SecretKey;
use iroh_relay::{
    client::{Client, ClientBuilder},
    protos::relay::{ClientToRelayMsg, RelayToClientMsg},
    tls::{CaTlsConfig, default_provider},
};
use std::{
    fs,
    net::{SocketAddr, TcpListener, UdpSocket},
    os::unix::fs::PermissionsExt,
    process::Stdio,
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};
use veil_link_proto::management::{Action, Reply};

const BIN: &str = env!("CARGO_BIN_EXE_veil-relay");
const TOKEN: &str = "local-fixture-only-token-0000000000000";
struct Fixture {
    dir: tempfile::TempDir,
    _server: Child,
    origin: String,
    metrics: SocketAddr,
    probe: SocketAddr,
    udp: SocketAddr,
    tls: rustls::ClientConfig,
    roots: CaTlsConfig,
    http: reqwest::Client,
}

impl Fixture {
    async fn new(registry: bool) -> Result<Self> {
        let _ = iroh_relay::tls::default_provider()
            .as_ref()
            .clone()
            .install_default();
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        fs::write(dir.path().join("tls.pem"), cert.cert.pem())?;
        fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem())?;
        let https = TcpListener::bind("127.0.0.1:0")?;
        let metrics = TcpListener::bind("127.0.0.1:0")?;
        let probe = TcpListener::bind("127.0.0.1:0")?;
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let address = https.local_addr()?;
        let access = if registry {
            "mode='registry'".to_string()
        } else {
            format!("mode='shared_token'\nshared_token='{TOKEN}'")
        };
        let config = format!(
            r#"hostname="127.0.0.1"
data_dir="{}"
[tls]
mode="manual"
cert="tls.pem"
key="key.pem"
[listen]
https="{address}"
metrics="{}"
http="{}"
quic="{}"
[access]
{access}
"#,
            dir.path().display(),
            metrics.local_addr()?,
            probe.local_addr()?,
            udp.local_addr()?
        );
        fs::write(dir.path().join("relay.toml"), config)?;
        let (metrics_addr, probe_addr) = (metrics.local_addr()?, probe.local_addr()?);
        let udp_addr = udp.local_addr()?;
        drop((https, metrics, probe, udp));
        let http = reqwest::Client::builder()
            .no_proxy()
            .tls_certs_only([reqwest::Certificate::from_der(cert.cert.der())?])
            .timeout(Duration::from_secs(3))
            .build()?;
        let origin = format!("https://{address}/");
        let mut server = Command::new(BIN)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        timeout(Duration::from_secs(8), async {
            loop {
                ensure!(server.try_wait()?.is_none(), "server exited early");
                if let Ok(r) = http.get(format!("{origin}healthz")).send().await
                    && r.status() == 200
                {
                    break;
                }
                sleep(Duration::from_millis(30)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        Ok(Self {
            dir,
            _server: server,
            origin,
            metrics: metrics_addr,
            probe: probe_addr,
            udp: udp_addr,
            roots: CaTlsConfig::custom_roots([cert.cert.der().clone()]),
            tls: CaTlsConfig::custom_roots([cert.cert.der().clone()])
                .client_config(default_provider())?,
            http,
        })
    }

    async fn admin(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(BIN)
            .current_dir(&self.dir)
            .args(args)
            .output()
            .await?;
        ensure!(
            output.status.success(),
            "admin failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    async fn manage(&self, key: &SecretKey, action: Action) -> Result<Reply> {
        let (headers, body) = action.sign(key, &self.origin)?;
        let url = format!("{}{}", self.origin.trim_end_matches('/'), action.path());
        Ok(self
            .http
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn connect(&self, key: &SecretKey, token: Option<&str>) -> Result<Client> {
        let mut builder = ClientBuilder::new(
            self.origin.parse::<iroh::RelayUrl>()?,
            key.clone(),
            DnsResolver::new(),
        )
        .tls_client_config(self.tls.clone());
        if let Some(token) = token {
            builder = builder.auth_token(token);
        }
        Ok(timeout(Duration::from_secs(4), builder.connect()).await??)
    }

    async fn register(&self) -> Result<SecretKey> {
        let host = SecretKey::generate();
        let invite = self.admin(&["invite", "--name", "office"]).await?;
        self.manage(
            &host,
            Action::Register {
                invite: invite.clone(),
                name: "office".into(),
            },
        )
        .await?;
        assert!(
            self.manage(
                &SecretKey::generate(),
                Action::Register {
                    invite,
                    name: "second".into()
                }
            )
            .await
            .is_err()
        );
        Ok(host)
    }
}

async fn disconnected(client: &mut Client) -> Result<()> {
    timeout(Duration::from_secs(4), async {
        while let Some(Ok(_)) = client.next().await {}
    })
    .await
    .context("relay did not disconnect endpoint")
}

#[tokio::test]
async fn registry_pair_forward_revoke_and_admin_remove() -> Result<()> {
    let f = Fixture::new(true).await?;
    let host = f.register().await?;
    let device = SecretKey::generate();
    assert!(f.connect(&device, None).await.is_err());
    let mut server = f.connect(&host, None).await?;
    let ticket = f
        .manage(&host, Action::Ticket { ttl_seconds: 60 })
        .await?
        .ticket
        .context("missing ticket")?;
    let mut phone = f.connect(&device, Some(&ticket)).await?;
    assert!(
        f.connect(&SecretKey::generate(), Some(&ticket))
            .await
            .is_err()
    );
    let id = device.public().to_string();
    f.manage(&host, Action::Add { device: id.clone() }).await?;
    // Treat the datagram as opaque bytes; do not parse VP.
    let opaque = b"\x00\xff\x03\x00\x83\x92";
    phone
        .send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: host.public(),
            datagrams: opaque.into(),
        })
        .await?;
    timeout(Duration::from_secs(4), async {
        loop {
            if let RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            } = server.next().await.context("server closed")??
            {
                assert_eq!(remote_endpoint_id, device.public());
                assert_eq!(datagrams.contents.as_ref(), opaque);
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let hosts = f.admin(&["hosts"]).await?;
    let rows: serde_json::Value = serde_json::from_str(&hosts)?;
    assert_eq!(rows[0]["devices"], 1);
    assert_eq!(rows[0]["online"], true);
    f.manage(&host, Action::Remove { device: id }).await?;
    disconnected(&mut phone).await?;
    assert!(f.connect(&device, None).await.is_err());
    assert!(f.connect(&device, Some(&ticket)).await.is_err());
    f.admin(&["remove", &host.public().to_string()]).await?;
    disconnected(&mut server).await?;
    assert!(f.connect(&host, None).await.is_err());
    assert_eq!(f.admin(&["hosts"]).await?, "[]");
    Ok(())
}

#[tokio::test]
async fn ticket_automatically_expires_and_disconnects() -> Result<()> {
    let f = Fixture::new(true).await?;
    let host = f.register().await?;
    let device = SecretKey::generate();
    let token = f
        .manage(&host, Action::Ticket { ttl_seconds: 2 })
        .await?
        .ticket
        .unwrap();
    let mut client = f.connect(&device, Some(&token)).await?;
    disconnected(&mut client).await?;
    assert!(f.connect(&device, Some(&token)).await.is_err());
    Ok(())
}

#[tokio::test]
async fn shared_token_probe_and_management_isolation() -> Result<()> {
    let f = Fixture::new(false).await?;
    let key = SecretKey::generate();
    assert!(f.connect(&key, None).await.is_err());
    assert!(f.connect(&key, Some("invalid")).await.is_err());
    let _client = f.connect(&key, Some(TOKEN)).await?;
    assert!(f.admin(&["invite", "--name", "forbidden"]).await.is_err());
    let metrics = f
        .http
        .get(format!("http://{}/metrics", f.metrics))
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics.contains("veil_online_endpoints 1\n"), "{metrics}");
    assert!(metrics.contains("reason=\"invalid_token\"} 2\n"));
    assert!(!metrics.contains(TOKEN) && !metrics.contains(&key.public().to_string()));
    let probe = f
        .http
        .get(format!("http://{}/generate_204", f.probe))
        .header("X-Iroh-Challenge", "test_1")
        .send()
        .await?;
    assert_eq!(probe.status(), 204);
    assert_eq!(probe.headers()["x-iroh-response"], "response test_1");
    for path in ["metrics", "admin", "v1/hosts/register"] {
        assert_eq!(
            f.http
                .get(format!("{}{path}", f.origin))
                .send()
                .await?
                .status(),
            404
        );
    }
    assert_eq!(
        f.http
            .post(format!("{}v1/hosts/register", f.origin))
            .body(vec![0; 5000])
            .send()
            .await?
            .status(),
        413
    );
    Ok(())
}

#[tokio::test]
async fn proof_cannot_be_replayed_redirected_or_retargeted() -> Result<()> {
    let f = Fixture::new(true).await?;
    let host = f.register().await?;
    let request = Action::Ticket { ttl_seconds: 30 };
    let (headers, body) = request.sign(&host, &f.origin)?;
    let post = |path: &str, body: Vec<u8>| {
        f.http
            .post(format!("{}{}", f.origin.trim_end_matches('/'), path))
            .headers(headers.clone())
            .body(body)
            .send()
    };
    assert_eq!(
        post("/v1/hosts/unregister", body.clone()).await?.status(),
        403
    );
    assert_eq!(post(request.path(), b"{}".to_vec()).await?.status(), 403);
    assert_eq!(post(request.path(), body.clone()).await?.status(), 200);
    assert_eq!(post(request.path(), body).await?.status(), 403);
    let unauthorized = SecretKey::generate();
    assert!(
        f.manage(
            &unauthorized,
            Action::Add {
                device: unauthorized.public().to_string()
            }
        )
        .await
        .is_err()
    );
    assert!(f.connect(&unauthorized, None).await.is_err());
    Ok(())
}

#[tokio::test]
async fn discovery_reports_loopback_address() -> Result<()> {
    let f = Fixture::new(true).await?;
    let udp = noq::Endpoint::client("127.0.0.1:0".parse()?)?;
    let addr = udp.local_addr()?;
    let discovery = iroh_relay::quic::QuicClient::new(udp, f.tls);
    let conn = timeout(
        Duration::from_secs(4),
        discovery.create_conn(f.udp, "127.0.0.1"),
    )
    .await??;
    let observed = timeout(Duration::from_secs(4), conn.observed_external_addr().next())
        .await?
        .context("no address observed")?;
    assert_eq!(observed, addr);
    Ok(())
}

#[tokio::test]
async fn encrypted_iroh_stream_uses_only_private_relay() -> Result<()> {
    use iroh::{Endpoint, RelayConfig, RelayMode, endpoint::presets::Minimal};
    use veil_link_proto::VP;

    let f = Fixture::new(false).await?;
    let relay = RelayConfig::new(f.origin.parse()?, None).with_auth_token(TOKEN);
    let make = || {
        Endpoint::builder(Minimal)
            .clear_ip_transports()
            .relay_mode(RelayMode::Custom(relay.clone().into()))
            .ca_tls_config(f.roots.clone())
            .alpns(vec![VP.to_vec()])
    };
    let (host, phone) = tokio::try_join!(make().bind(), make().bind())?;
    timeout(Duration::from_secs(10), async {
        tokio::join!(host.online(), phone.online());
        let host_id = host.id();
        let phone_id = phone.id();
        let address = host.addr();
        assert!(address.ip_addrs().next().is_none());
        let client = async {
            let conn = phone.connect(address, VP).await?;
            assert_eq!(conn.remote_id(), host_id);
            let (mut tx, mut rx) = conn.open_bi().await?;
            tx.write_all(b"fixture").await?;
            let mut response = [0; 4];
            rx.read_exact(&mut response).await?;
            assert_eq!(&response, b"pong");
            assert!(conn.paths().iter().any(|p| p.is_relay()));
            conn.close(0u32.into(), b"done");
            Ok::<_, anyhow::Error>(())
        };
        let server = async {
            let conn = host.accept().await.context("host stopped")?.await?;
            assert_eq!(conn.remote_id(), phone_id);
            assert_eq!(conn.alpn(), VP);
            let (mut tx, mut rx) = conn.accept_bi().await?;
            let mut body = [0; 7];
            rx.read_exact(&mut body).await?;
            assert_eq!(&body, b"fixture");
            tx.write_all(b"pong").await?;
            conn.closed().await;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(client, server)?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    tokio::join!(host.close(), phone.close());
    Ok(())
}

async fn snapshot(response: &mut reqwest::Response) -> Result<serde_json::Value> {
    let mut line = Vec::new();
    loop {
        let chunk = response.chunk().await?.context("presence stream ended")?;
        line.extend_from_slice(&chunk);
        if line.ends_with(b"\n") {
            return Ok(serde_json::from_slice(&line)?);
        }
    }
}

#[tokio::test]
async fn presence_is_scoped_live_replay_safe_and_revocable() -> Result<()> {
    let f = Fixture::new(true).await?;
    let a = f.register().await?;
    let b = f.register().await?;
    let unrelated = f.register().await?;
    let phone = SecretKey::generate();
    let device = phone.public().to_string();
    let first = a.public().to_string();
    let second = b.public().to_string();
    let action = Action::Presence {
        hosts: vec![
            first.clone(),
            second.clone(),
            unrelated.public().to_string(),
        ],
    };
    let url = format!("{}v1/devices/presence", f.origin);
    let (headers, body) = action.sign(&phone, &f.origin)?;
    let post = || {
        f.http
            .post(&url)
            .headers(headers.clone())
            .body(body.clone())
            .send()
    };
    assert_eq!(post().await?.status(), 403);
    for key in [&a, &b] {
        f.manage(
            key,
            Action::Add {
                device: device.clone(),
            },
        )
        .await?;
    }
    assert_eq!(post().await?.status(), 403);
    let _other = f.connect(&unrelated, None).await?;
    let (h, data) = action.sign(&phone, &f.origin)?;
    let request = || {
        f.http
            .post(&url)
            .headers(h.clone())
            .body(data.clone())
            .send()
    };
    let mut response = request().await?.error_for_status()?;
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    assert_eq!(request().await?.status(), 403);
    assert_eq!(
        snapshot(&mut response).await?,
        serde_json::json!({&first:false,&second:false})
    );
    let conn = f.connect(&a, None).await?;
    assert_eq!(
        snapshot(&mut response).await?,
        serde_json::json!({&first:true,&second:false})
    );
    drop(conn);
    assert_eq!(
        snapshot(&mut response).await?,
        serde_json::json!({&first:false,&second:false})
    );
    let _b = f.connect(&b, None).await?;
    assert_eq!(
        snapshot(&mut response).await?,
        serde_json::json!({&first:false,&second:true})
    );
    f.manage(&b, Action::Remove { device }).await?;
    assert_eq!(
        snapshot(&mut response).await?,
        serde_json::json!({&first:false})
    );
    f.admin(&["remove", &first]).await?;
    assert_eq!(snapshot(&mut response).await?, serde_json::json!({}));
    assert!(response.chunk().await?.is_none());
    Ok(())
}
