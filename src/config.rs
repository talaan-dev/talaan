//! Configuration: a TOML file, then `TALAAN_*` environment variables on top (12-factor).
//! Secrets can come from `*_FILE` paths, which is how Kubernetes and systemd hand them over.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Base DN of the directory, e.g. `dc=example,dc=org`.
    pub suffix: String,
    pub data_dir: PathBuf,
    /// Root DN, not stored as an entry. Defaults to `cn=admin,<suffix>`.
    pub admin_dn: Option<String>,
    pub admin_password: Option<String>,
    pub admin_password_file: Option<PathBuf>,
    /// Bearer token for the HTTP API and SCIM. Unset: only Basic logins work.
    pub api_token: Option<String>,
    pub api_token_file: Option<PathBuf>,
    /// Log format: `json` (default) or `text`.
    pub log_format: String,
    pub ldap: LdapConfig,
    pub http: HttpConfig,
    pub modules: Modules,
    pub webhooks: Vec<WebhookConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapConfig {
    pub listen: String,
    /// LDAPS listener, enabled when set together with `tls_cert` and `tls_key`.
    pub ldaps_listen: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Health probes, metrics, API and SCIM share this listener.
    pub listen: String,
}

/// Optional modules, switched with `talaan config enable|disable <module>`.
/// A module also has to be compiled in (Cargo feature of the same name).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Modules {
    pub api: bool,
    pub scim: bool,
    pub metrics: bool,
    pub webhooks: bool,
    /// OTLP trace export. Also switched on by `OTEL_EXPORTER_OTLP_ENDPOINT`.
    pub otlp: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    /// HMAC-SHA256 key; when set every delivery carries `X-Talaan-Signature: sha256=<hex>`.
    pub secret: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            suffix: "dc=example,dc=org".into(),
            data_dir: "./data".into(),
            admin_dn: None,
            admin_password: None,
            admin_password_file: None,
            api_token: None,
            api_token_file: None,
            log_format: "json".into(),
            ldap: LdapConfig::default(),
            http: HttpConfig::default(),
            modules: Modules::default(),
            webhooks: vec![],
        }
    }
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:3389".into(),
            ldaps_listen: None,
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".into(),
        }
    }
}

impl Default for Modules {
    fn default() -> Self {
        Self {
            api: true,
            scim: true,
            metrics: true,
            webhooks: true,
            otlp: false,
        }
    }
}

/// Module names for the CLI, with the Cargo feature that provides each.
pub const MODULES: &[(&str, bool)] = &[
    ("api", cfg!(feature = "api")),
    ("scim", cfg!(feature = "scim")),
    ("metrics", cfg!(feature = "metrics")),
    ("webhooks", cfg!(feature = "webhooks")),
    ("otlp", cfg!(feature = "otlp")),
];

fn read_secret(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .map_err(|e| format!("reading {}: {e}", path.display()))
}

/// `--config`, else `TALAAN_CONFIG` (handled by clap), else `./talaan.toml` if present.
pub fn default_path(given: Option<&Path>) -> Option<PathBuf> {
    given
        .map(Path::to_path_buf)
        .or_else(|| Some(PathBuf::from("talaan.toml")).filter(|p| p.exists()))
}

impl Config {
    /// Parse the file and apply the environment, without checking secrets.
    pub fn read(path: Option<&Path>) -> Result<Config, String> {
        let mut c: Config = match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("reading {}: {e}", p.display()))?;
                toml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?
            }
            None => Config::default(),
        };
        c.apply_env(|k| std::env::var(k).ok());
        Ok(c)
    }

    /// Everything `serve` needs: read, apply env, load secrets, validate.
    pub fn load(path: Option<&Path>) -> Result<Config, String> {
        let mut c = Self::read(path)?;
        c.resolve()?;
        Ok(c)
    }

    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) {
        let set = |slot: &mut String, k: &str| {
            if let Some(v) = get(k) {
                *slot = v;
            }
        };
        set(&mut self.suffix, "TALAAN_SUFFIX");
        set(&mut self.ldap.listen, "TALAAN_LDAP_LISTEN");
        set(&mut self.http.listen, "TALAAN_HTTP_LISTEN");
        set(&mut self.log_format, "TALAAN_LOG_FORMAT");
        if let Some(v) = get("TALAAN_DATA_DIR") {
            self.data_dir = v.into();
        }
        let opt = |slot: &mut Option<String>, k: &str| {
            if let Some(v) = get(k) {
                *slot = Some(v);
            }
        };
        opt(&mut self.admin_dn, "TALAAN_ADMIN_DN");
        opt(&mut self.admin_password, "TALAAN_ADMIN_PASSWORD");
        opt(&mut self.api_token, "TALAAN_API_TOKEN");
        opt(&mut self.ldap.ldaps_listen, "TALAAN_LDAPS_LISTEN");
        let path = |slot: &mut Option<PathBuf>, k: &str| {
            if let Some(v) = get(k) {
                *slot = Some(v.into());
            }
        };
        path(&mut self.admin_password_file, "TALAAN_ADMIN_PASSWORD_FILE");
        path(&mut self.api_token_file, "TALAAN_API_TOKEN_FILE");
        path(&mut self.ldap.tls_cert, "TALAAN_TLS_CERT");
        path(&mut self.ldap.tls_key, "TALAAN_TLS_KEY");
        if let Some(url) = get("TALAAN_WEBHOOK_URL") {
            self.webhooks.push(WebhookConfig {
                url,
                secret: get("TALAAN_WEBHOOK_SECRET"),
            });
        }
        if get("OTEL_EXPORTER_OTLP_ENDPOINT").is_some()
            || get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_some()
        {
            self.modules.otlp = true;
        }
    }

    /// Read secret files and check what must be present.
    pub fn resolve(&mut self) -> Result<(), String> {
        if let Some(p) = &self.admin_password_file {
            self.admin_password = Some(read_secret(p)?);
        }
        if let Some(p) = &self.api_token_file {
            self.api_token = Some(read_secret(p)?);
        }
        match &self.admin_password {
            Some(p) if p.len() >= 12 => {}
            _ => {
                return Err("admin password missing or shorter than 12 characters \
                            (set TALAAN_ADMIN_PASSWORD or admin_password_file)"
                    .into());
            }
        }
        if self.api_token.as_ref().is_some_and(|t| t.len() < 32) {
            return Err("api token must be at least 32 characters".into());
        }
        if self.admin_dn.is_none() {
            self.admin_dn = Some(format!("cn=admin,{}", self.suffix));
        }
        if self.ldap.ldaps_listen.is_some()
            && (self.ldap.tls_cert.is_none() || self.ldap.tls_key.is_none())
        {
            return Err("ldaps_listen needs tls_cert and tls_key".into());
        }
        for (name, compiled) in MODULES {
            if self.module(name) && !compiled {
                tracing::warn!(
                    module = name,
                    "module enabled in config but not compiled into this build; ignoring"
                );
            }
        }
        Ok(())
    }

    pub fn module(&self, name: &str) -> bool {
        let m = &self.modules;
        match name {
            "api" => m.api,
            "scim" => m.scim,
            "metrics" => m.metrics,
            "webhooks" => m.webhooks,
            "otlp" => m.otlp,
            _ => false,
        }
    }

    /// Enabled in config and compiled in.
    pub fn active(&self, name: &str) -> bool {
        self.module(name) && MODULES.iter().any(|(n, c)| *n == name && *c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_overrides_file_and_validates() {
        let mut c: Config = toml::from_str(
            "suffix = \"dc=a\"\n[ldap]\nlisten = \"127.0.0.1:1\"\n[modules]\nscim = false",
        )
        .unwrap();
        c.apply_env(|k| match k {
            "TALAAN_LDAP_LISTEN" => Some("127.0.0.1:2".into()),
            "TALAAN_ADMIN_PASSWORD" => Some("long-enough-pass".into()),
            "OTEL_EXPORTER_OTLP_ENDPOINT" => Some("http://collector:4318".into()),
            _ => None,
        });
        c.resolve().unwrap();
        assert_eq!(c.ldap.listen, "127.0.0.1:2");
        assert_eq!(c.admin_dn.as_deref(), Some("cn=admin,dc=a"));
        assert!(!c.module("scim") && c.module("api") && c.module("otlp"));

        let mut weak = Config {
            admin_password: Some("short".into()),
            ..Config::default()
        };
        assert!(weak.resolve().is_err());
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
    }
}
