//! Versioned, origin-bound proof of possession for the fixed management API.
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http::HeaderMap;
use iroh_base::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const SKEW: u64 = 60;
pub const MAX_BODY: usize = 4096;
pub const PRESENCE: &str = "/v1/devices/presence";
pub const REGISTER: &str = "/v1/hosts/register";
pub const TICKET: &str = "/v1/tickets";
pub const ADD: &str = "/v1/devices/register";
pub const REMOVE: &str = "/v1/devices/remove";
pub const UNREGISTER: &str = "/v1/hosts/unregister";

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Presence { hosts: Vec<String> },
    Register { invite: String, name: String },
    Ticket { ttl_seconds: u32 },
    Add { device: String },
    Remove { device: String },
    Unregister,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64
}

pub fn digest(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn random_token() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

pub fn invite(origin: &str) -> String {
    format!("veil1.{}.{}", B64.encode(origin), random_token())
}

pub fn check_invite(code: &str, origin: &str) -> Result<()> {
    let mut parts = code.split('.');
    ensure!(
        parts.next() == Some("veil1")
            && parts.next() == Some(B64.encode(origin).as_str())
            && B64.decode(parts.next().unwrap_or_default())?.len() == 32
            && parts.next().is_none(),
        "invalid_invite"
    );
    Ok(())
}

pub fn parse_id(value: &str) -> Result<EndpointId> {
    let id = value.parse::<EndpointId>()?;
    ensure!(id.to_string() == value, "noncanonical_id");
    Ok(id)
}

pub fn origin(value: &str) -> Result<String> {
    let mut url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.host().is_some()
            && url.port() != Some(0),
        "invalid_relay"
    );
    // iroh normalizes DNS names to absolute names. Use one origin for signing.
    if let Some(domain) = url
        .domain()
        .and_then(|v| v.strip_suffix('.'))
        .map(str::to_owned)
    {
        ensure!(!domain.ends_with('.'), "invalid_relay");
        url.set_host(Some(&domain))?;
    }
    Ok(url.to_string())
}

fn envelope(
    origin: &str,
    host: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    format!(
        "veil-relay-v1\n{origin}\n{host}\nPOST\n{path}\n{timestamp}\n{nonce}\n{}",
        hex::encode(digest(body))
    )
}

impl Action {
    pub fn path(&self) -> &'static str {
        match self {
            Self::Presence { .. } => PRESENCE,
            Self::Register { .. } => REGISTER,
            Self::Ticket { .. } => TICKET,
            Self::Add { .. } => ADD,
            Self::Remove { .. } => REMOVE,
            Self::Unregister => UNREGISTER,
        }
    }
    pub fn sign(&self, key: &SecretKey, origin: &str) -> Result<(HeaderMap, Vec<u8>)> {
        let host = key.public().to_string();
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let ts = now();
        let body = serde_json::to_vec(self)?;
        ensure!(body.len() <= MAX_BODY, "body_too_large");
        let msg = envelope(origin, &host, self.path(), ts, &nonce, &body);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse()?);
        headers.insert("x-veil-host", host.parse()?);
        headers.insert("x-veil-timestamp", ts.into());
        headers.insert("x-veil-nonce", nonce.parse()?);
        headers.insert(
            "x-veil-signature",
            hex::encode(key.sign(msg.as_bytes()).to_bytes()).parse()?,
        );
        Ok((headers, body))
    }
}

pub struct Signed {
    pub host: String,
    pub nonce: String,
    pub timestamp: i64,
    pub action: Action,
}

pub fn verify(
    origin: &str,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
    clock: i64,
) -> Result<Signed> {
    let header = |key: &str| -> Result<&str> {
        let mut values = headers.get_all(key).iter();
        let value = values
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing_header"))?;
        ensure!(values.next().is_none(), "duplicate_header");
        Ok(value.to_str()?)
    };
    ensure!(
        header("content-type")? == "application/json" && body.len() <= MAX_BODY,
        "invalid_body"
    );
    let host = header("x-veil-host")?;
    let key = parse_id(host)?;
    let nonce = header("x-veil-nonce")?;
    let timestamp = header("x-veil-timestamp")?.parse::<i64>()?;
    ensure!(
        timestamp.abs_diff(clock) <= SKEW && nonce.len() == 32 && hex::decode(nonce).is_ok(),
        "invalid_window"
    );
    let signature = Signature::try_from(hex::decode(header("x-veil-signature")?)?.as_slice())?;
    key.verify(
        envelope(origin, host, path, timestamp, nonce, body).as_bytes(),
        &signature,
    )?;
    let action: Action = serde_json::from_slice(body)?;
    ensure!(action.path() == path, "wrong_operation");
    Ok(Signed {
        host: host.to_owned(),
        nonce: nonce.to_owned(),
        timestamp,
        action,
    })
}

#[test]
fn proof_binds_origin_operation_payload_and_clock() {
    let key = SecretKey::from_bytes(&[7; 32]);
    let origin = origin("https://Example.com.:443").unwrap();
    assert_eq!(origin, "https://example.com/");
    let (h, b) = Action::Unregister.sign(&key, &origin).unwrap();
    assert!(verify(&origin, UNREGISTER, &h, &b, now()).is_ok());
    assert!(verify(&origin, TICKET, &h, &b, now()).is_err());
    assert!(verify(&origin, UNREGISTER, &h, b"{}", now()).is_err());
    assert!(verify(&origin, UNREGISTER, &h, &b, now() + 180).is_err());
    assert!(verify("https://other.example/", UNREGISTER, &h, &b, now()).is_err());
}

#[test]
fn invite_is_origin_bound_and_noncanonical_ids_are_rejected() {
    let host = "https://relay.example/";
    let code = invite(host);
    assert!(check_invite(&code, host).is_ok());
    assert!(check_invite(&code, "https://other.example/").is_err());
    assert!(check_invite(&format!("{code}."), host).is_err());
    for url in [
        "http://localhost/",
        "https://u:p@host/",
        "https://relay.example/path",
        "https://relay.example/?token=secret",
        "https://relay.example/#bad",
    ] {
        assert!(origin(url).is_err());
    }
    let key = SecretKey::from_bytes(&[2; 32]).public();
    assert_eq!(parse_id(&key.to_string()).unwrap(), key);
    assert!(parse_id(&key.to_string().to_ascii_uppercase()).is_err());
}

#[test]
fn duplicate_headers_fail_closed() {
    let key = SecretKey::generate();
    let url = "https://relay.example/";
    let (mut headers, body) = Action::Unregister.sign(&key, url).unwrap();
    headers.append("x-veil-host", key.public().to_string().parse().unwrap());
    assert!(verify(url, UNREGISTER, &headers, &body, now()).is_err());
}
