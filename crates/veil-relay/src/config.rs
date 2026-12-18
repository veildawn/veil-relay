use crate::{
    access::{Gate, Mode},
    registry::Registry,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use veil_link_proto::management as api;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: String,
    pub data_dir: PathBuf,
    pub tls: Tls,
    pub listen: Listen,
    pub access: Access,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Tls {
    Manual {
        cert: PathBuf,
        key: PathBuf,
    },
    Acme {
        contact: Option<String>,
        #[serde(default)]
        staging: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub http: Option<SocketAddr>,
    pub https: SocketAddr,
    pub quic: Option<SocketAddr>,
    pub metrics: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Access {
    Registry,
    SharedToken { shared_token: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub bytes_per_second: u32,
    pub burst_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes_per_second: 2_000_000,
            burst_bytes: 4_000_000,
        }
    }
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        // A TOML parser error can include the token. Never echo the input.
        let config: Config = toml::from_str(&fs::read_to_string(path)?)
            .map_err(|_| anyhow::anyhow!("invalid config; see deploy/relay.example.toml"))?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(self.data_dir.is_absolute(), "data_dir must be absolute");
        ensure!(
            !self.hostname.is_empty()
                && self
                    .hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
            "expected a hostname without port"
        );
        self.origin()?;
        ensure!(
            self.listen
                .metrics
                .is_none_or(|addr| addr.ip().is_loopback()),
            "metrics must bind to loopback"
        );
        ensure!(
            self.limits.bytes_per_second == 0 || self.limits.burst_bytes >= 65536,
            "burst_bytes must be >= 65536"
        );
        if let Tls::Acme { contact, .. } = &self.tls {
            ensure!(
                contact.as_ref().is_none_or(|email| email.contains('@'))
                    && self.listen.https.port() == 443,
                "ACME TLS-ALPN-01 requires TCP 443 and a valid email if provided"
            );
        }
        if let Access::SharedToken { shared_token } = &self.access {
            ensure!(
                (32..=256).contains(&shared_token.len())
                    && shared_token.bytes().all(|b| b.is_ascii_graphic()),
                "shared_token must be 32–256 printable non-space ASCII bytes"
            );
        }
        Ok(())
    }

    pub fn origin(&self) -> Result<String> {
        api::origin(&format!(
            "https://{}:{}/",
            self.hostname,
            self.listen.https.port()
        ))
    }

    pub fn private_dir(&self) -> Result<()> {
        if !self.data_dir.try_exists()? {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.data_dir)?;
        }
        let meta = self.data_dir.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == nix::unistd::geteuid().as_raw()
                && meta.mode() & 0o077 == 0,
            "data_dir must be a private directory owned by this user (chmod 700)"
        );
        Ok(())
    }

    pub fn gate(&self) -> Result<Gate> {
        Ok(Gate::new(match &self.access {
            Access::Registry => {
                Mode::Registry(Registry::open(&self.data_dir.join("registry.sqlite"))?)
            }
            Access::SharedToken { shared_token } => Mode::Shared(api::digest(shared_token)),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Config {
        toml::from_str(include_str!("../../../deploy/relay.example.toml")).unwrap()
    }

    #[test]
    fn example_validates_and_uses_secure_defaults() {
        let config = example();
        config.validate().unwrap();
        assert!(matches!(config.access, Access::Registry));
        assert_eq!(config.origin().unwrap(), "https://relay.example.com/");
        assert_eq!(config.limits.bytes_per_second, 2_000_000);
    }

    #[test]
    fn acme_accepts_omitted_contact_but_rejects_invalid_email() {
        let source = include_str!("../../../deploy/relay.example.toml");
        let without = source
            .lines()
            .filter(|line| !line.starts_with("contact ="))
            .collect::<Vec<_>>()
            .join("\n");
        toml::from_str::<Config>(&without)
            .unwrap()
            .validate()
            .unwrap();
        let invalid = source.replace("admin@example.com", "invalid");
        assert!(
            toml::from_str::<Config>(&invalid)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn rejects_weak_auth_public_metrics_and_ambiguous_origins() {
        let mut config = example();
        config.access = Access::SharedToken {
            shared_token: "".into(),
        };
        assert!(config.validate().is_err());
        let mut config = example();
        config.listen.metrics = Some("0.0.0.0:9090".parse().unwrap());
        assert!(config.validate().is_err());
        let mut config = example();
        for host in [
            "",
            "relay.example.com/path",
            "login@example.com",
            "relay.example.com:444",
            "*.example.com",
        ] {
            config.hostname = host.to_owned();
            assert!(config.validate().is_err(), "{host}");
        }
    }
}
