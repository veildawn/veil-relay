use crate::{access::Gate, config::Config, tls::Accept};
use anyhow::Result;
use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::{
    Request,
    body::{Frame, Incoming},
    server::conn::http1,
    service::{Service as _, service_fn},
};
use hyper_util::rt::TokioIo;
use iroh_relay::{
    http::{ProtocolVersion, RELAY_PROBE_RELATIVE_PATH, RELAY_RELATIVE_PATH},
    server::{
        ClientRateLimit, Metrics, RelayUrls,
        http_server::{BytesBody, RelayService, RelayServiceWithNotify},
        streams::MaybeTlsStream,
    },
};
use std::{
    convert::Infallible,
    num::NonZeroU32,
    sync::{Arc, Mutex, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    time::timeout,
};
use veil_link_proto::management as api;

const DEADLINE: Duration = Duration::from_secs(10);
#[derive(Clone, Copy)]
pub enum Port {
    Https,
    Probe,
    Metrics,
}

pub struct State {
    pub origin: String,
    pub gate: Gate,
    pub relay: RelayService,
    pub metrics: Arc<Metrics>,
    pub tls: Accept,
    rate: Mutex<(Instant, usize)>,
    presence_rate: Mutex<(Instant, usize)>,
    streams: Arc<Semaphore>,
}

impl State {
    pub fn new(config: &Config) -> Result<Arc<Self>> {
        let gate = config.gate()?;
        let metrics = Arc::new(Metrics::default());
        let origin = config.origin()?;
        let mut builder = RelayService::builder()
            .access(Arc::new(gate.clone()))
            .metrics(metrics.clone())
            .min_protocol_version(ProtocolVersion::V2)
            .relay_urls(RelayUrls::new([origin.parse()?])?);
        if let Some(bytes) = NonZeroU32::new(config.limits.bytes_per_second) {
            let mut limit = ClientRateLimit::new(bytes);
            limit.max_burst_bytes = NonZeroU32::new(config.limits.burst_bytes);
            builder = builder.client_rx_ratelimit(limit);
        }
        Ok(Arc::new(Self {
            origin,
            gate,
            relay: builder.build()?,
            metrics,
            tls: Accept::configure(config)?,
            rate: Mutex::new((Instant::now(), 0)),
            presence_rate: Mutex::new((Instant::now(), 0)),
            streams: Arc::new(Semaphore::new(1024)),
        }))
    }

    pub fn metrics_text(&self) -> String {
        let [token, unregistered, unavailable] = self.gate.denied();
        let exp = self.tls.expires.load(Relaxed);
        let remaining = if exp == 0 { -1 } else { exp - api::now() };
        format!(
            concat!(
                "veil_online_endpoints {}\n",
                "veil_forwarded_bytes_total {}\n",
                "veil_received_bytes_total {}\n",
                "veil_ratelimited_bytes_total {}\n",
                "veil_rejected_total{{reason=\"invalid_token\"}} {}\n",
                "veil_rejected_total{{reason=\"not_registered\"}} {}\n",
                "veil_rejected_total{{reason=\"unavailable\"}} {}\n",
                "veil_certificate_remaining_seconds {}\n"
            ),
            self.gate.online().len(),
            self.metrics.bytes_sent.get(),
            self.metrics.bytes_recv.get(),
            self.metrics.bytes_rx_ratelimited_total.get(),
            token,
            unregistered,
            unavailable,
            remaining
        )
    }

    fn allow(counter: &Mutex<(Instant, usize)>, limit: usize) -> bool {
        let mut rate = counter.lock().unwrap();
        if rate.0.elapsed() >= Duration::from_secs(1) {
            *rate = (Instant::now(), 0);
        }
        if rate.1 >= limit {
            return false;
        }
        rate.1 += 1;
        true
    }

    async fn manage(self: Arc<Self>, req: Request<Incoming>) -> Response<BytesBody> {
        if !Self::allow(&self.rate, 32) {
            return reply(429, "rate_limited");
        }
        let (parts, body) = req.into_parts();
        let Ok(body) = Limited::new(body, api::MAX_BODY).collect().await else {
            return reply(413, "invalid_body");
        };
        let result = tokio::task::spawn_blocking(move || {
            let signed = api::verify(
                &self.origin,
                parts.uri.path(),
                &parts.headers,
                &body.to_bytes(),
                api::now(),
            )?;
            self.gate.mutate(self.relay.clients(), |db| {
                db.manage(signed, &self.origin, api::now())
            })
        })
        .await;
        if let Ok(Ok(result)) = result {
            let mut res = reply(200, serde_json::to_vec(&result).expect("JSON reply"));
            res.headers_mut()
                .insert("content-type", "application/json".parse().unwrap());
            res
        } else {
            reply(403, "denied")
        }
    }

    async fn presence(
        self: Arc<Self>,
        req: Request<Incoming>,
        streaming: Arc<Notify>,
    ) -> Response<BytesBody> {
        if !Self::allow(&self.presence_rate, 128) {
            return reply(429, "rate_limited");
        }
        let Ok(permit) = self.streams.clone().try_acquire_owned() else {
            return reply(429, "busy");
        };
        let (parts, body) = req.into_parts();
        let Ok(body) = Limited::new(body, api::MAX_BODY).collect().await else {
            return reply(413, "invalid_body");
        };
        let Ok(Ok(mut sub)) = tokio::task::spawn_blocking(move || {
            let signed = api::verify(
                &self.origin,
                api::PRESENCE,
                &parts.headers,
                &body.to_bytes(),
                api::now(),
            )?;
            self.gate.subscribe(signed)
        })
        .await
        else {
            return reply(403, "denied");
        };
        sub.updates.mark_changed();
        let frames =
            futures::stream::unfold((sub, permit, false), |(mut sub, permit, done)| async move {
                if done {
                    return None;
                }
                let mut line = Vec::new();
                let mut done = false;
                match timeout(Duration::from_secs(12), sub.updates.changed()).await {
                    Ok(Ok(())) => {
                        let states = sub.updates.borrow_and_update();
                        done = states.is_empty();
                        serde_json::to_writer(&mut line, &*states).expect("serializable snapshot");
                    }
                    Ok(Err(_)) => return None,
                    Err(_) => {} // Blank heartbeat keeps idle connections observable.
                }
                line.push(b'\n');
                Some((
                    Ok::<_, Infallible>(Frame::data(Bytes::from(line))),
                    (sub, permit, done),
                ))
            });
        streaming.notify_one();
        Response::builder()
            .header("content-type", "application/x-ndjson")
            .header("cache-control", "no-store, no-transform")
            .header("x-accel-buffering", "no")
            .body(Box::new(StreamBody::new(Box::pin(frames))) as BytesBody)
            .unwrap()
    }

    async fn dispatch(
        self: Arc<Self>,
        req: Request<Incoming>,
        port: Port,
        streaming: Arc<Notify>,
    ) -> Response<BytesBody> {
        let method = req.method();
        let path = req.uri().path().strip_prefix('/').unwrap_or("");
        match (port, method, path) {
            (Port::Https, &Method::GET, RELAY_RELATIVE_PATH) => {
                RelayServiceWithNotify::with_timeout(
                    self.relay.clone(),
                    Arc::new(Notify::new()),
                    DEADLINE,
                )
                .call(req)
                .await
                .expect("infallible relay service")
            }
            (Port::Https, &Method::GET, RELAY_PROBE_RELATIVE_PATH) => {
                let mut res = reply(200, "");
                res.headers_mut()
                    .insert("access-control-allow-origin", "*".parse().unwrap());
                res
            }
            (Port::Https, &Method::GET, "healthz") => reply(200, "ok\n"),
            (Port::Https, &Method::POST, "v1/devices/presence") if req.uri().query().is_none() => {
                self.presence(req, streaming).await
            }
            (Port::Https, &Method::POST, path)
                if path.starts_with("v1/") && req.uri().query().is_none() =>
            {
                self.manage(req).await
            }
            (Port::Metrics, &Method::GET, "metrics") => {
                let mut res = reply(200, self.metrics_text());
                res.headers_mut().insert(
                    "content-type",
                    "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
                );
                res
            }
            (Port::Probe, &Method::GET, "generate_204") => {
                let mut res = reply(204, "");
                if let Some(v) = req
                    .headers()
                    .get("x-iroh-challenge")
                    .and_then(|v| v.to_str().ok())
                    && (1..64).contains(&v.len())
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                {
                    res.headers_mut()
                        .insert("x-iroh-response", format!("response {v}").parse().unwrap());
                }
                res
            }
            _ => reply(404, "not_found"),
        }
    }

    async fn connection(
        self: Arc<Self>,
        tcp: TcpStream,
        port: Port,
        streaming: Arc<Notify>,
    ) -> Result<()> {
        // RelayService downcasts upgraded streams to this exact type.
        let stream = if matches!(port, Port::Https) {
            let Some(tls) = self.tls.accept(tcp).await? else {
                return Ok(());
            };
            MaybeTlsStream::Tls(tls)
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(32768)
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |req| {
                    let state = self.clone();
                    let streaming = streaming.clone();
                    async move { Ok::<_, Infallible>(state.dispatch(req, port, streaming).await) }
                }),
            )
            .with_upgrades()
            .await?;
        Ok(())
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener, port: Port) -> Result<()> {
        let capacity = Arc::new(Semaphore::new(256));
        loop {
            let permit = capacity.clone().acquire_owned().await?;
            let (tcp, _) = listener.accept().await?;
            let state = self.clone();
            tokio::spawn(async move {
                let streaming = Arc::new(Notify::new());
                let connection = state.connection(tcp, port, streaming.clone());
                tokio::pin!(connection);
                tokio::select! {
                    _ = &mut connection => {},
                    _ = tokio::time::sleep(DEADLINE) => {},
                    _ = streaming.notified() => {
                        // Only an authenticated stream may outlive the handshake
                        // deadline. It has its own permit, separate from handshakes.
                        drop(permit);
                        let _ = timeout(Duration::from_secs(1800), connection).await;
                    }
                }
            });
        }
    }

    pub async fn sweep(self: Arc<Self>) -> Result<()> {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let state = self.clone();
            tokio::task::spawn_blocking(move || {
                state.gate.sweep(state.relay.clients(), api::now())
            })
            .await??;
        }
    }
}

fn reply(code: u16, body: impl Into<Bytes>) -> Response<BytesBody> {
    Response::builder()
        .status(StatusCode::from_u16(code).unwrap())
        .header("cache-control", "no-store")
        .body(Box::new(Full::new(body.into())) as BytesBody)
        .unwrap()
}
