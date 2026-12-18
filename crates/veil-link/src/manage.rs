use anyhow::{Result, ensure};
use iroh::SecretKey;
use std::{collections::HashSet, io, time::Duration};
use tokio::time::{sleep, timeout};
use veil_link_proto::{
    self as wire,
    manage::Action as Op,
    management::{self as api, Action, parse_id},
};

pub struct Job {
    pub id: u64,
    pub origin: String,
    pub action: Action,
    pub window: Option<u64>,
}

impl Job {
    pub fn management(id: u64, command: wire::Manage) -> Result<Self> {
        let origin = api::origin(&command.relay_url)?;
        let action = match command.action {
            Some(Op::Register(reg)) => {
                api::check_invite(&reg.invite, &origin)?;
                Action::Register {
                    invite: reg.invite,
                    name: reg.name,
                }
            }
            Some(Op::AddDevice(device)) => {
                parse_id(&device)?;
                Action::Add { device }
            }
            Some(Op::RemoveDevice(device)) => {
                parse_id(&device)?;
                Action::Remove { device }
            }
            Some(Op::Unregister(true)) => Action::Unregister,
            _ => anyhow::bail!("invalid_operation"),
        };
        Ok(Self {
            id,
            origin,
            action,
            window: None,
        })
    }
}

pub struct Management {
    key: SecretKey,
    origins: HashSet<String>,
    client: reqwest::Client,
}

impl Management {
    pub fn new(key: SecretKey, origins: HashSet<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .build()?;
        Ok(Self {
            key,
            origins,
            client,
        })
    }

    pub async fn run(&self, job: &Job) -> Result<api::Reply, &'static str> {
        // Leave room for the host's eight-second command deadline, including backoff.
        match timeout(Duration::from_secs(7), self.execute(job)).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(error)) => match error.downcast_ref::<reqwest::Error>() {
                Some(e) if e.is_connect() => Err("management_unreachable"),
                Some(e) if e.status() == Some(reqwest::StatusCode::FORBIDDEN) => {
                    Err("management_denied")
                }
                _ => Err("management_failed"),
            },
            Err(_) => Err("management_failed"),
        }
    }

    async fn execute(&self, job: &Job) -> Result<api::Reply> {
        ensure!(self.origins.contains(&job.origin), "unknown_relay");
        let (headers, bytes) = job.action.sign(&self.key, &job.origin)?;
        let url = format!("{}{}", job.origin.trim_end_matches('/'), job.action.path());
        // A registration can consume a one-time invite. Only retry a broken
        // connection before HTTP delivery, using the same signed proof.
        let mut delays = [100, 200, 400, 800, 1600].into_iter();
        let mut res = loop {
            let result = self
                .client
                .post(&url)
                .headers(headers.clone())
                .body(bytes.clone())
                .send()
                .await;
            match result {
                Err(e) if interrupted_connect(&e) => {
                    let Some(ms) = delays.next() else {
                        return Err(e.into());
                    };
                    sleep(Duration::from_millis(ms)).await;
                }
                other => break other?.error_for_status()?,
            }
        };
        ensure!(res.status() == 200, "management_failed");
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await? {
            ensure!(body.len() + chunk.len() <= api::MAX_BODY, "reply_too_large");
            body.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&body)?)
    }
}

fn interrupted_connect(e: &reqwest::Error) -> bool {
    use std::error::Error;
    // The connector can wrap a TLS I/O error in an outer Other error.
    if !e.is_connect() {
        return false;
    }
    let mut cause = e.source();
    while let Some(err) = cause {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            if matches!(
                io.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
            cause = io.get_ref().map(|inner| inner as &dyn Error);
        } else {
            cause = err.source();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    async fn exercise(drops: usize, response: &[u8], expected: Option<&str>) -> Result<()> {
        let provider = iroh_relay::tls::default_provider();
        let _ = provider.as_ref().clone().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let server = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )?;
        let tls = TlsAcceptor::from(std::sync::Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("https://{}/", listener.local_addr()?);
        let manager = Management {
            key: SecretKey::generate(),
            origins: HashSet::from([origin.clone()]),
            client: reqwest::Client::builder()
                .no_proxy()
                .tls_certs_only([reqwest::Certificate::from_der(cert.cert.der())?])
                .build()?,
        };
        let job = Job {
            id: 1,
            action: Action::Register {
                invite: api::invite(&origin),
                name: "Example".into(),
            },
            origin,
            window: None,
        };
        let serve = async {
            for _ in 0..drops {
                let (mut sock, _) = listener.accept().await?;
                // Consume the ClientHello and close before returning a certificate.
                let mut hello = [0; 4096];
                ensure!(sock.read(&mut hello).await? > 0);
            }
            if expected == Some("management_unreachable") {
                return Ok::<_, anyhow::Error>(());
            }
            let mut conn = tls.accept(listener.accept().await?.0).await?;
            let mut data = Vec::new();
            let body = serde_json::to_vec(&job.action)?;
            while !data.ends_with(&body) {
                ensure!(conn.read_buf(&mut data).await? > 0 && data.len() < 8192);
            }
            ensure!(data.starts_with(b"POST /v1/hosts/register "));
            conn.write_all(response).await?;
            conn.shutdown().await?;
            Ok(())
        };
        let (result, served) = timeout(Duration::from_secs(8), async {
            tokio::join!(manager.run(&job), serve)
        })
        .await?;
        served?;
        assert_eq!(result.err(), expected);
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn handshake_interruptions_retry_but_denial_and_lost_reply_do_not() -> Result<()> {
        exercise(2, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", None).await?;
        exercise(
            0,
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            Some("management_denied"),
        )
        .await?;
        exercise(0, b"", Some("management_failed")).await?;
        exercise(6, b"", Some("management_unreachable")).await
    }
}
