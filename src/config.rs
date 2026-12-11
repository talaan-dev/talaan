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
    /// Where `data_dir` came from, for `talaan config show` and start-up errors: TALAAN_DATA_DIR,
    /// the config file, TALAAN_DEFAULT_DATA_DIR (the image's or unit's default), or ./data.
    #[serde(skip)]
    pub data_dir_source: String,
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
    /// More naming contexts served besides `suffix` (another domain, or a child domain).
    pub additional_suffixes: Vec<String>,
    pub index: IndexConfig,
    pub security: SecurityConfig,
    pub limits: LimitsConfig,
    /// 0.6.0: the rules for new passwords, and the Argon2id cost of new hashes.
    pub password: PasswordConfig,
    pub replication: ReplicationConfig,
    pub access: AccessConfig,
    /// Access rules, added to the built-in ones unless `access.keep_default_rules = false`.
    pub acl: Vec<AclRuleConfig>,
    pub schema: SchemaConfig,
    pub gateway: GatewayConfig,
    pub web: WebUiConfig,
    pub mcp: McpConfig,
    pub proxy: ProxyConfig,
    /// Raft cluster with automatic failover (feature `raft`). Absent: a single server or replicas.
    pub cluster: Option<ClusterConfig>,
}

/// `[cluster]`: every member has the same `members` list; `id` picks this one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    /// Unique, never reused for a member that starts from empty data. Unset: taken from the
    /// host name's StatefulSet ordinal (`talaan-2` is id 3).
    pub id: Option<u64>,
    pub secret: Option<String>,
    pub secret_file: Option<PathBuf>,
    /// Raft log entries between snapshots (default 10 000).
    pub snapshot_every: Option<u64>,
    /// The largest Raft message (a snapshot, or a batch of log entries) a member accepts, in MiB
    /// (default 64, 1 to 4096). A late or lagging member gets the whole event log as one
    /// snapshot and holds it about three times in memory while installing it: raise the memory
    /// with it. Past it the leader logs an error and that member stays behind.
    pub max_message_mib: Option<u64>,
    /// A member added later (`talaan cluster add`): start and wait to be added instead of
    /// forming the cluster. Never set it to false on a member that was not in the first list.
    #[serde(default)]
    pub join: bool,
    /// Pod ordinal -> member id, for a pod that replaces a member that lost its data: it must
    /// come back under a NEW id (e.g. `0 = 7`). Unlisted pods are ordinal + 1.
    #[serde(default)]
    pub ordinal_ids: std::collections::BTreeMap<String, u64>,
    /// A TOML file with an `[ordinal_ids]` table, read at start and merged with `ordinal_ids`.
    /// The chart mounts it from its own ConfigMap, so a change restarts no pod: only the
    /// replaced pod, deleted by hand, picks it up.
    #[serde(default)]
    pub ordinal_ids_file: Option<PathBuf>,
    /// Set by `resolve` when this pod's id came from `ordinal_ids`: a replacement, which joins.
    #[serde(skip)]
    pub replacement: bool,
    /// Raft on its own listener, e.g. "0.0.0.0:7946", for the members only: TLS with
    /// `raft_tls_cert` (default: the HTTPS certificate), the cluster secret as Bearer token, no
    /// PROXY protocol or HTTP rate limits. Members' `raft_url` then name this port as https://,
    /// and the HTTP port may serve HTTPS. Unset: Raft on the HTTP port, as before 0.5.
    #[serde(default)]
    pub raft_listen: Option<String>,
    /// Certificate and key for `raft_listen` (PEM). Default: `http.tls_cert` / `http.tls_key`.
    /// Separate so a running cluster can move Raft to TLS before the HTTP port turns HTTPS.
    #[serde(default)]
    pub raft_tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub raft_tls_key: Option<PathBuf>,
    /// CA (PEM, may hold several) that members' Raft certificates must chain to. Unset: the
    /// public web roots.
    #[serde(default)]
    pub raft_ca_file: Option<PathBuf>,
    /// `raft_listen` without TLS, for local tests only: Raft (directory data, password hashes,
    /// the cluster secret) crosses the network in plain text. Logged as a warning at start.
    #[serde(default)]
    pub insecure_raft: bool,
    /// A write that reaches a follower is sent to the leader and answered from there (default).
    /// false: the follower answers with a referral (LDAP) or 503 (HTTP), as before 0.5.
    #[serde(default = "yes")]
    pub forward_writes: bool,
    /// With `raft_listen`: ALSO serve Raft on the HTTP port. Only while moving a running cluster
    /// to `raft_listen` (`talaan cluster move`); turn it off afterwards.
    #[serde(default)]
    pub raft_on_http_port: bool,
    /// Keep Raft on the plain-HTTP port (the 0.4 layout) of a cluster that already runs it.
    /// Required from 0.6.0 for that layout (the traffic stays unencrypted): Raft and forwarded
    /// writes carry password hashes, passwords and the cluster secret.
    #[serde(default)]
    pub legacy_raft_on_http_port: bool,
    /// id -> how to reach that member: the founding members (not needed with `join`).
    #[serde(default)]
    pub members: std::collections::BTreeMap<String, ClusterMember>,
    /// Which credentials Raft accepts (design 3.3). `secret` (default): the cluster secret. `both`
    /// and `certs`: certificate mode, where the Raft listener requires a member certificate and
    /// plain HTTP is refused. In `certs` the cluster secret is neither sent on Raft traffic nor checked
    /// by the Raft routes; it is still required (32+ characters) for the other modes and for membership.
    #[serde(default)]
    pub auth: ClusterAuth,
    /// The cluster's UUID (lowercase), which every member certificate carries in its URI SAN.
    /// Required in certificate mode.
    #[serde(default)]
    pub cluster_id: Option<String>,
    /// `sha256/<base64>` of each intermediate that signs member certificates (1 or 2). A member
    /// certificate must chain through one of them. Required in certificate mode.
    #[serde(default)]
    pub member_intermediates: Vec<String>,
}

/// `cluster.auth` (design 3.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterAuth {
    #[default]
    Secret,
    /// Outbound Raft traffic sends the cluster secret and the member certificate. Inbound, the TLS listener
    /// requires a member certificate at the handshake, so the secret-only path is not reachable yet.
    Both,
    Certs,
}

impl ClusterAuth {
    /// The certificate modes: Raft requires a member certificate on TLS.
    pub fn certs(self) -> bool {
        self != ClusterAuth::Secret
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ClusterAuth::Secret => "secret",
            ClusterAuth::Both => "both",
            ClusterAuth::Certs => "certs",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterMember {
    /// Where peers send Raft messages: this member's `raft_listen` (https://), or its HTTP
    /// listener without one.
    pub raft_url: String,
    /// Sent to clients as the referral while this member leads.
    pub ldap_url: String,
    /// This member's HTTP API (failed logins are reported to the leader's).
    pub api_url: String,
}

/// A StatefulSet pod's member id from its host name (`talaan-2` is 3, unless mapped), and
/// whether it came from `ordinal_ids`.
fn pod_id(
    host: &str,
    ordinal_ids: &std::collections::BTreeMap<String, u64>,
) -> Option<(u64, bool)> {
    let n = host.rsplit_once('-')?.1.parse::<u64>().ok()?;
    Some(match ordinal_ids.get(&n.to_string()) {
        Some(id) => (*id, true),
        None => (n + 1, false),
    })
}

/// Forward-auth for API gateways (module `gateway`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GatewayConfig {
    /// How long a successful decision is reused, e.g. "30s"; "0s" disables the cache.
    pub cache_ttl: String,
    /// Proxies whose X-Forwarded-For is trusted for the client address ("10.0.0.0/8" or an IP).
    pub trusted_proxies: Vec<String>,
    /// Must change at next login: send such users here with a 303 (e.g. the web UI's
    /// /ui/change-password). Unset: a 403 with X-Talaan-Reason: password-change-required (nginx
    /// auth_request needs that: it turns a 303 into a 500).
    pub change_password_url: Option<String>,
    /// Let users whose password must change through anyway (apps that can't send them anywhere).
    pub allow_pending_password_change: bool,
    /// Form of X-Talaan-Group-Dns: "semicolon" (one header, the default), "json" (one header, a
    /// JSON array) or "repeated" (one header per group).
    pub group_dns_header: GroupDnsHeader,
}

/// The form of the gateway's group-DN header (talaan-gateway's `GroupDnsHeader`).
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GroupDnsHeader {
    #[default]
    Semicolon,
    Json,
    Repeated,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            cache_ttl: "30s".into(),
            trusted_proxies: vec![],
            change_password_url: None,
            allow_pending_password_change: false,
            group_dns_header: GroupDnsHeader::default(),
        }
    }
}

impl GatewayConfig {
    /// A change_password_url the gateway can send: an http(s) URL or an absolute path, nothing a
    /// Location header can't carry (talaan-gateway would silently fall back to the 403).
    pub fn validate(&self) -> Result<(), String> {
        match &self.change_password_url {
            Some(u)
                if !(u.starts_with("https://")
                    || u.starts_with("http://")
                    // A path, not `//host` or `/\host` (protocol-relative: another site).
                    || (u.starts_with('/') && !u.starts_with("//") && !u.starts_with("/\\")))
                    || u.chars().any(|c| c.is_whitespace() || c.is_control()) =>
            {
                Err(format!(
                    "gateway.change_password_url {u:?}: must be an http(s) URL or a path starting with a single /, without spaces"
                ))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SchemaConfig {
    /// Enforce required attributes and value syntax on writes (turn off only to import data).
    pub enforce: bool,
    /// `memberOf` and access rules follow groups inside groups. Widens access when a rule names
    /// a group that contains other groups. Off by default.
    pub nested_groups: bool,
}

impl Default for SchemaConfig {
    fn default() -> Self {
        Self {
            enforce: true,
            nested_groups: false,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IndexConfig {
    /// Attributes to index for fast searches. Unset: Talaan's default list.
    pub attributes: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Refuse password binds on unencrypted LDAP connections.
    pub require_tls_for_bind: bool,
    /// Failed binds within `failure_window_seconds` that lock an account (0 = never).
    pub account_lockout_failures: u32,
    pub account_lockout_seconds: u64,
    /// Failed binds from one client IP that lock that IP (0 = never).
    pub ip_lockout_failures: u32,
    pub ip_lockout_seconds: u64,
    pub failure_window_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Operations per second per client IP, LDAP and HTTP together (0 = unlimited).
    pub requests_per_second_per_ip: f64,
    /// Short bursts above the rate (default: twice the rate).
    pub burst: f64,
    /// Open LDAP connections in total / per client IP (0 = unlimited).
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Entries one search by anyone but the admin returns (default 5000 from 0.6.0; 0 =
    /// unlimited); past it, the first ones and sizeLimitExceeded.
    pub max_search_entries: usize,
    /// Entries a paged search returns in all (default 50000; 0 = unlimited).
    pub max_paged_entries: usize,
    /// How long one search may run (default 10000 ms; 0 = unlimited); past it, timeLimitExceeded.
    pub search_time_limit_ms: u64,
    /// 0.5.1: DNs, and groups whose members, the search limits don't apply to (sync accounts
    /// such as Keycloak, Authentik or SSSD). Limits only: access rules still apply.
    pub exempt: Vec<String>,
    /// 0.5.1: password checks (Argon2id, 19 MiB each) running at once; 0 = the CPUs, at most 4.
    pub max_concurrent_hashes: usize,
    /// 0.5.1: how long a password check may wait for a slot before "busy" (LDAP 51, HTTP 429).
    pub hash_wait_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordConfig {
    /// Characters (not bytes) a new password needs at least / at most.
    pub min_length: usize,
    pub max_length: usize,
    /// How many of lowercase, uppercase, digits and other characters (ASCII; 0-4) it must use.
    pub require_classes: u8,
    /// Refuse a password containing the user's own uid, cn or mail local part.
    pub forbid_uid: bool,
    /// Must change at next login: an account marked `pwdReset: TRUE` (by a reset that asks for
    /// it) may bind, but do nothing else until it changes its own password. On by default;
    /// false keeps `pwdReset` an ordinary attribute, as in 0.5.x.
    pub enforce_must_change: bool,
    /// Mark every password someone other than the user sets (resets, LDAP and SCIM
    /// provisioning). Off by default; needs `enforce_must_change`.
    pub must_change_after_reset: bool,
    /// The Argon2id cost of new hashes; it can only be raised from the defaults. Each password
    /// check holds `argon2_memory_kib` while it runs, up to `limits.max_concurrent_hashes` at once.
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        // Not core's default (1 / no max, kept for 0.4.x compatibility): 0.6.0 asks for 8.
        let c = talaan_core::Argon2Cost::MIN;
        Self {
            min_length: 8,
            max_length: 1024,
            require_classes: 0,
            forbid_uid: false,
            enforce_must_change: true,
            must_change_after_reset: false,
            argon2_memory_kib: c.m_kib,
            argon2_iterations: c.t,
            argon2_parallelism: c.p,
        }
    }
}

impl PasswordConfig {
    pub fn policy(&self) -> talaan_core::PasswordPolicy {
        talaan_core::PasswordPolicy {
            min_length: self.min_length,
            max_length: self.max_length,
            require_classes: self.require_classes,
            forbid_uid: self.forbid_uid,
        }
    }

    pub fn cost(&self) -> talaan_core::Argon2Cost {
        talaan_core::Argon2Cost {
            m_kib: self.argon2_memory_kib,
            t: self.argon2_iterations,
            p: self.argon2_parallelism,
        }
    }

    /// The policy makes sense and the cost is within talaan-core's floor (only stronger) and
    /// ceiling: checked at start-up and by `talaan config show`.
    pub fn validate(&self) -> Result<(), String> {
        self.policy().validate()?;
        if self.must_change_after_reset && !self.enforce_must_change {
            return Err(
                "[password] must_change_after_reset needs enforce_must_change = true: without it, \
                 the mark would do nothing"
                    .into(),
            );
        }
        let (c, lo, hi) = (
            self.cost(),
            talaan_core::Argon2Cost::MIN,
            talaan_core::Argon2Cost::MAX,
        );
        if c.m_kib < lo.m_kib || c.t < lo.t || c.p < lo.p {
            return Err(format!(
                "[password] argon2 cost below the minimum ({} KiB, {} iterations, parallelism {}): it can only be raised",
                lo.m_kib, lo.t, lo.p
            ));
        }
        if c.m_kib > hi.m_kib || c.t > hi.t || c.p > hi.p {
            return Err(format!(
                "[password] argon2 cost above the maximum ({} KiB, {} iterations, parallelism {})",
                hi.m_kib, hi.t, hi.p
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplicationConfig {
    /// `primary` (default), `replica`, or `auto`: replica unless the host name ends in `-0`
    /// (the first pod of a Kubernetes StatefulSet).
    pub role: String,
    /// The primary's HTTP URL, for replicas, e.g. `http://talaan-0.talaan:8080`.
    pub primary_url: Option<String>,
    /// The primary's LDAP URL, sent as a referral for writes. Default: derived from `primary_url`.
    pub primary_ldap_url: Option<String>,
    /// The primary's API token, for replicas.
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    pub poll_interval_ms: u64,
    /// Long-poll: the primary holds each request up to this many seconds waiting for a change,
    /// so replicas see changes within milliseconds (0 = poll every `poll_interval_ms`).
    pub long_poll_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    /// Keep the built-in rules: logged-in users read everything (never secrets) and may change
    /// their own password.
    pub keep_default_rules: bool,
    /// Only the configured admin (and the API token) may lock, unlock or disable accounts
    /// (`talaanLockedUntil`, `pwdAccountLockedTime`, SCIM `active`), whatever the rules say.
    /// On by default from 0.6.0 (off: the rules decide, as in 0.5.x). Set it the same
    /// on every cluster member: the leader applies writes, but any member answers the web UI.
    pub admin_only_account_state: bool,
}

impl AccessConfig {
    /// The lockout and disable attributes, which `admin_only_account_state` reserves.
    pub const ACCOUNT_STATE: [&'static str; 2] = ["talaanLockedUntil", "pwdAccountLockedTime"];
}

impl Config {
    /// Whether some access rule lets a non-admin write the lockout or disable attributes
    /// (a rule with `write` on all attributes, or naming one of them).
    pub fn rules_write_account_state(&self) -> bool {
        self.acl.iter().any(|r| {
            r.allow.iter().any(|a| a.eq_ignore_ascii_case("write"))
                && r.attributes.as_ref().is_none_or(|list| {
                    list.iter().any(|a| {
                        AccessConfig::ACCOUNT_STATE
                            .iter()
                            .any(|s| a.trim().eq_ignore_ascii_case(s))
                    })
                })
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclRuleConfig {
    /// Base DN the rule covers, with everything below it.
    pub subtree: String,
    /// `anyone`, `anonymous`, `users`, `self`, `dn:<dn>` or `group:<dn>`.
    pub who: String,
    /// Any of `read`, `write`, `add`, `delete`.
    pub allow: Vec<String>,
    /// Limit the rule to these attributes (read and write); omit for all.
    pub attributes: Option<Vec<String>>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            require_tls_for_bind: false,
            account_lockout_failures: 5,
            account_lockout_seconds: 300,
            ip_lockout_failures: 20,
            ip_lockout_seconds: 900,
            failure_window_seconds: 300,
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            requests_per_second_per_ip: 0.0,
            burst: 0.0,
            max_connections: 4096,
            max_connections_per_ip: 0,
            // On by default from 0.6.0 (core's recommended values); 0 turns one off.
            max_search_entries: 5_000,
            max_paged_entries: 50_000,
            search_time_limit_ms: 10_000,
            exempt: vec![],
            max_concurrent_hashes: 0,
            hash_wait_ms: 2_000,
        }
    }
}

impl Default for ReplicationConfig {
    fn default() -> Self {
        Self {
            role: "primary".into(),
            primary_url: None,
            primary_ldap_url: None,
            token: None,
            token_file: None,
            poll_interval_ms: 1000,
            long_poll_seconds: 25,
        }
    }
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            keep_default_rules: true,
            admin_only_account_state: true,
        }
    }
}

impl AclRuleConfig {
    pub fn to_rule(&self) -> Result<talaan_core::AclRule, String> {
        let allow: Vec<&str> = self.allow.iter().map(String::as_str).collect();
        let attrs: Option<Vec<&str>> = self
            .attributes
            .as_ref()
            .map(|a| a.iter().map(String::as_str).collect());
        talaan_core::AclRule::new(&self.subtree, &self.who, &allow, attrs.as_deref())
            .map_err(|e| format!("acl rule for `{}` / `{}`: {e}", self.subtree, self.who))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LdapConfig {
    pub listen: String,
    /// LDAPS listener, enabled when set together with `tls_cert` and `tls_key`.
    pub ldaps_listen: Option<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// CA (PEM) for client certificates: enables SASL EXTERNAL over LDAPS and StartTLS.
    pub client_ca: Option<PathBuf>,
    /// Random key (at least 32 bytes) that signs paged-results cookies. Required in cluster
    /// mode: the same file on every member, so a cookie works on any of them. On a single server,
    /// unset means a random key per process, and paged searches end at restart. Not derived from
    /// the cluster secret: cookies are readable by every LDAP reader. Unix: not readable by other
    /// users and not writable by its group (`mode & 0o027 == 0`: 0400, 0600 or 0440); at most 4 KiB.
    pub paging_key_file: Option<PathBuf>,
    /// The key read from `paging_key_file` by `resolve`.
    #[serde(skip)]
    pub paging_key: Option<SecretKey>,
}

/// A signing key read from a key file. Its `Debug` output hides the bytes.
#[derive(Clone)]
pub struct SecretKey(Vec<u8>);

impl SecretKey {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// A fixed key for tests that build a cluster config.
    #[cfg(test)]
    pub fn for_tests() -> Self {
        SecretKey(vec![7; 32])
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Health probes, metrics, API, SCIM and the web UI share this listener.
    pub listen: String,
    /// Serve HTTPS with this PEM certificate chain and key (both, or neither).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Strict-Transport-Security on every response when this listener serves HTTPS: browsers then
    /// refuse plain HTTP to this host for that long. Seconds; 0 turns it off. Default one year.
    pub hsts_max_age: u64,
    /// Add `includeSubDomains` (every subdomain must serve HTTPS too). Default off.
    pub hsts_include_subdomains: bool,
    /// Add `preload` (for browsers' built-in HSTS lists; hard to undo). Needs include_subdomains
    /// and at least a year. Default off.
    pub hsts_preload: bool,
}

impl HttpConfig {
    /// The Strict-Transport-Security value, when this listener serves HTTPS and HSTS is on.
    pub fn hsts(&self) -> Option<String> {
        if self.tls_cert.is_none() || self.hsts_max_age == 0 {
            return None;
        }
        let mut v = format!("max-age={}", self.hsts_max_age);
        if self.hsts_include_subdomains {
            v.push_str("; includeSubDomains");
        }
        if self.hsts_preload {
            v.push_str("; preload");
        }
        Some(v)
    }
}

/// `[web]`: the web UI (module `web`) at `/ui`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebUiConfig {
    /// Key that signs session cookies; the same on every server so a session works on all of
    /// them. Unset: a random key per process (sessions end at restart). Same file rules as
    /// `ldap.paging_key_file`: at most 4 KiB, not readable by other users and not writable by its
    /// group (Unix: 0400, 0600 or 0440), at least 32 bytes once trimmed.
    pub session_secret_file: Option<PathBuf>,
    /// Mark cookies Secure (HTTPS only). Default: on when this server serves HTTPS.
    pub secure_cookie: Option<bool>,
    /// The key read from `session_secret_file` by `resolve`: trimmed, at least 32 bytes.
    #[serde(skip)]
    pub session_secret: Option<SecretKey>,
    /// Which web UI: `classic` (server-rendered pages, the default) or `tailwind` (the modern UI:
    /// its built files from `assets_dir` under /ui, and its JSON API under /ui/api).
    pub ui: WebUi,
    /// With `ui = "tailwind"`: the directory holding talaan-web-tailwind's built files (its
    /// image copies them there). Mount it read-only into Talaan.
    pub assets_dir: Option<PathBuf>,
    /// A `TALAAN_WEB_UI` value that is neither `classic` nor `tailwind`: refused by `resolve`, as
    /// the same typo in the file is.
    #[serde(skip)]
    pub ui_from_env_invalid: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebUi {
    #[default]
    Classic,
    Tailwind,
}

/// `[mcp]`: the MCP server (module `mcp`) at `/mcp`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    /// Offer the tools that change entries (add, modify, delete, unlock). Default: read-only.
    pub allow_writes: bool,
}

/// `[proxy]`: PROXY protocol from TCP load balancers, on every listener.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Balancers (CIDR or IP) whose PROXY header names the client. Every connection from them
    /// MUST carry the header; others are taken as they are.
    pub trusted: Vec<String>,
    /// How long a trusted balancer may take to send the header.
    pub header_timeout: String,
    /// Listeners that read the header: "ldap" (LDAP and LDAPS) and "http". HTTP is opt-in: it also
    /// carries probes and, in a cluster, Raft between members, which never send a header.
    pub listeners: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            trusted: vec![],
            header_timeout: "5s".into(),
            listeners: vec!["ldap".into()],
        }
    }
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
    /// Forward-auth endpoint for API gateways (`/gateway/auth`). Off unless turned on.
    pub gateway: bool,
    /// Web UI at `/ui`. Off unless turned on.
    pub web: bool,
    /// MCP server for AI assistants at `/mcp`. Off unless turned on.
    pub mcp: bool,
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
            data_dir_source: "default".into(),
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
            additional_suffixes: vec![],
            index: IndexConfig::default(),
            security: SecurityConfig::default(),
            limits: LimitsConfig::default(),
            password: PasswordConfig::default(),
            replication: ReplicationConfig::default(),
            access: AccessConfig::default(),
            acl: vec![],
            schema: SchemaConfig::default(),
            gateway: GatewayConfig::default(),
            web: WebUiConfig::default(),
            mcp: McpConfig::default(),
            proxy: ProxyConfig::default(),
            cluster: None,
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
            client_ca: None,
            paging_key_file: None,
            paging_key: None,
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".into(),
            tls_cert: None,
            tls_key: None,
            hsts_max_age: 31_536_000,
            hsts_include_subdomains: false,
            hsts_preload: false,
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
            gateway: false,
            web: false,
            mcp: false,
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
    ("gateway", cfg!(feature = "gateway")),
    ("raft", cfg!(feature = "raft")),
    ("web", cfg!(feature = "web")),
    ("mcp", cfg!(feature = "mcp")),
];

/// Compiled-in capabilities that are not `[modules]` switches.
pub const REPLICA_BUILT: bool = cfg!(feature = "replica");

/// A signing-key file: at most 4 KiB, readable and writable by its owner only (Unix), and
/// at least 32 bytes once trimmed. The file is opened once, and its size and mode are read from
/// that open handle, so the checks and the read see the same file. `setting` names the config key
/// in errors; `purpose` says what the key signs and why a short one is weak.
fn read_key_file(p: &Path, setting: &str, purpose: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    // Checked by path before the open: opening a FIFO blocks until a writer appears. The handle's
    // own metadata is checked again below, for the bytes that are read.
    let by_path = std::fs::metadata(p).map_err(|e| format!("reading {}: {e}", p.display()))?;
    if !by_path.is_file() {
        return Err(format!("{setting} {} is not a regular file", p.display()));
    }
    let file = std::fs::File::open(p).map_err(|e| format!("reading {}: {e}", p.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("reading {}: {e}", p.display()))?;
    if !meta.is_file() {
        return Err(format!("{setting} {} is not a regular file", p.display()));
    }
    if meta.len() > 4096 {
        return Err(format!(
            "{setting} {} is {} bytes: a key is a short random string (4 KiB at most)",
            p.display(),
            meta.len()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Other users get nothing and the group may only read: Kubernetes mounts a secret
        // with fsGroup as 0440 even when defaultMode is 0400, so group read is allowed.
        if meta.permissions().mode() & 0o027 != 0 {
            return Err(format!(
                "{setting} {} is writable by its group or readable by other users: \
                 make it mode 0400 (`chmod 0400 {}`)",
                p.display(),
                p.display()
            ));
        }
    }
    // Non-Unix builds have no mode bits to check: the key file must sit where only the service
    // account can read it. The rest of the checks run everywhere.
    // Read at most one byte past the limit: a file that grew after its size was read is refused.
    let mut raw = Vec::new();
    (&file)
        .take(4097)
        .read_to_end(&mut raw)
        .map_err(|e| format!("reading {}: {e}", p.display()))?;
    if raw.len() > 4096 {
        return Err(format!(
            "{setting} {} grew past 4 KiB while it was read: a key is a short random string",
            p.display()
        ));
    }
    let key = raw.trim_ascii();
    if key.len() < 32 {
        return Err(format!(
            "{setting} {} holds {} bytes: {purpose}. Put at least 32 random characters in it \
             (`openssl rand -base64 48`)",
            p.display(),
            key.len()
        ));
    }
    Ok(key.to_vec())
}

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

impl ClusterConfig {
    /// `max_message_mib` in bytes (default 64 MiB).
    pub fn max_message_bytes(&self) -> usize {
        (self.max_message_mib.unwrap_or(64) as usize) * 1024 * 1024
    }
}

impl Config {
    /// Parse the file and apply the environment, without checking secrets.
    pub fn read(path: Option<&Path>) -> Result<Config, String> {
        Self::read_with(path, |k| std::env::var(k).ok())
    }

    /// `read` with the environment as a function (tests). data_dir, highest first:
    /// TALAAN_DATA_DIR, the file's `data_dir`, TALAAN_DEFAULT_DATA_DIR (what the image or the
    /// systemd unit sets, so it never overrides the file), then ./data.
    pub fn read_with(
        path: Option<&Path>,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Config, String> {
        let mut c: Config = match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("reading {}: {e}", p.display()))?;
                let mut c: Config =
                    toml::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
                if text
                    .parse::<toml::Table>()
                    .is_ok_and(|t| t.contains_key("data_dir"))
                {
                    c.data_dir_source = format!("the config file {}", p.display());
                }
                c
            }
            None => Config::default(),
        };
        if c.data_dir_source == "default"
            && let Some(d) = get("TALAAN_DEFAULT_DATA_DIR").filter(|d| !d.is_empty())
        {
            c.data_dir = d.into();
            c.data_dir_source = "TALAAN_DEFAULT_DATA_DIR".into();
        }
        c.apply_env(get);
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
            self.data_dir_source = "TALAAN_DATA_DIR".into();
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
        path(&mut self.http.tls_cert, "TALAAN_HTTP_TLS_CERT");
        path(&mut self.http.tls_key, "TALAAN_HTTP_TLS_KEY");
        if let Some(v) = get("TALAAN_HTTP_HSTS_MAX_AGE").and_then(|v| v.trim().parse().ok()) {
            self.http.hsts_max_age = v;
        }
        path(
            &mut self.web.session_secret_file,
            "TALAAN_WEB_SESSION_SECRET_FILE",
        );
        path(&mut self.ldap.client_ca, "TALAAN_CLIENT_CA");
        path(&mut self.web.assets_dir, "TALAAN_WEB_ASSETS_DIR");
        match get("TALAAN_WEB_UI").as_deref() {
            Some("tailwind") => self.web.ui = WebUi::Tailwind,
            Some("classic") => self.web.ui = WebUi::Classic,
            Some(other) => self.web.ui_from_env_invalid = Some(other.to_string()),
            None => {}
        }
        if let Some(url) = get("TALAAN_WEBHOOK_URL") {
            self.webhooks.push(WebhookConfig {
                url,
                secret: get("TALAAN_WEBHOOK_SECRET"),
            });
        }
        if let Some(v) = get("TALAAN_ADDITIONAL_SUFFIXES") {
            self.additional_suffixes = v
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
        }
        if let Some(v) = get("TALAAN_REQUIRE_TLS_FOR_BIND") {
            self.security.require_tls_for_bind = matches!(v.as_str(), "1" | "true" | "yes");
        }
        if let Some(v) = get("TALAAN_RATE_LIMIT").and_then(|v| v.parse().ok()) {
            self.limits.requests_per_second_per_ip = v;
        }
        if let Some(v) = get("TALAAN_MAX_CONNECTIONS_PER_IP").and_then(|v| v.parse().ok()) {
            self.limits.max_connections_per_ip = v;
        }
        set(&mut self.replication.role, "TALAAN_REPLICATION_ROLE");
        opt(
            &mut self.replication.primary_url,
            "TALAAN_REPLICATION_PRIMARY_URL",
        );
        opt(
            &mut self.replication.primary_ldap_url,
            "TALAAN_REPLICATION_PRIMARY_LDAP_URL",
        );
        opt(&mut self.replication.token, "TALAAN_REPLICATION_TOKEN");
        path(
            &mut self.replication.token_file,
            "TALAAN_REPLICATION_TOKEN_FILE",
        );
        if get("OTEL_EXPORTER_OTLP_ENDPOINT").is_some()
            || get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_some()
        {
            self.modules.otlp = true;
        }
    }

    pub fn is_replica(&self) -> bool {
        self.replication.role == "replica"
    }

    /// Read secret files and check what must be present.
    pub fn resolve(&mut self) -> Result<(), String> {
        self.password.validate()?;
        self.gateway.validate()?;
        if let Some(p) = &self.admin_password_file {
            self.admin_password = Some(read_secret(p)?);
        }
        if let Some(p) = &self.api_token_file {
            self.api_token = Some(read_secret(p)?);
        }
        for d in &self.limits.exempt {
            talaan_core::domain::dn::normalize(d)
                .map_err(|_| format!("limits.exempt: {d:?} is not a DN"))?;
        }
        if let Some(p) = &self.web.session_secret_file {
            // Raw bytes: a key from `head -c 48 /dev/urandom` is not text. It signs session
            // cookies: an empty key lets anyone forge an admin session, and a short one can be
            // guessed offline from one captured cookie.
            let key = read_key_file(
                p,
                "web.session_secret_file",
                "it signs login sessions, and a key under 32 bytes can be guessed from one captured cookie",
            )?;
            self.web.session_secret = Some(SecretKey(key));
        }
        if let Some(p) = &self.ldap.paging_key_file {
            let key = read_key_file(
                p,
                "ldap.paging_key_file",
                "it signs paged-results cookies, and a key under 32 bytes can be guessed",
            )?;
            self.ldap.paging_key = Some(SecretKey(key));
        }
        // One key for both would let a paged-results cookie act as a session-cookie MAC oracle.
        if let (Some(paging), Some(session)) = (&self.ldap.paging_key, &self.web.session_secret)
            && paging.bytes() == session.bytes()
        {
            return Err(
                "ldap.paging_key_file and web.session_secret_file hold the same key: give each its \
                 own random key (`openssl rand -base64 48`)"
                    .into(),
            );
        }
        if self.http.hsts_preload
            && (!self.http.hsts_include_subdomains || self.http.hsts_max_age < 31_536_000)
        {
            return Err(
                "http.hsts_preload needs hsts_include_subdomains = true and hsts_max_age of at \
                        least 31536000 (one year), as the browsers' preload lists require"
                    .into(),
            );
        }
        if let Some(v) = &self.web.ui_from_env_invalid {
            return Err(format!(
                "TALAAN_WEB_UI must be classic or tailwind, not {v:?}"
            ));
        }
        if self.web.ui == WebUi::Tailwind {
            match &self.web.assets_dir {
                Some(d) if d.join("index.html").is_file() => {}
                Some(d) => {
                    return Err(format!(
                        "web.assets_dir {} has no index.html: point it at talaan-web-tailwind's \
                         built files (the image copies them to the directory you mount)",
                        d.display()
                    ));
                }
                None => {
                    return Err(
                        "web.ui = \"tailwind\" needs web.assets_dir: the directory with \
                                talaan-web-tailwind's built files"
                            .into(),
                    );
                }
            }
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
        if self.http.tls_cert.is_some() != self.http.tls_key.is_some() {
            return Err("http.tls_cert and http.tls_key go together".into());
        }
        for p in &self.proxy.trusted {
            p.parse::<talaan_proxy::Cidr>()
                .map_err(|e| format!("proxy.trusted `{p}`: {e}"))?;
        }
        humantime::parse_duration(&self.proxy.header_timeout)
            .map_err(|e| format!("proxy.header_timeout: {e}"))?;
        if let Some(l) = self
            .proxy
            .listeners
            .iter()
            .find(|l| !["ldap", "http"].contains(&l.as_str()))
        {
            return Err(format!("proxy.listeners: `{l}` is not ldap or http"));
        }
        if self.ldap.ldaps_listen.is_some()
            && (self.ldap.tls_cert.is_none() || self.ldap.tls_key.is_none())
        {
            return Err("ldaps_listen needs tls_cert and tls_key".into());
        }
        if let Some(p) = &self.replication.token_file {
            self.replication.token = Some(read_secret(p)?);
        }
        if self.replication.role == "auto" {
            let host = std::env::var("HOSTNAME").unwrap_or_default();
            self.replication.role = if host.ends_with("-0") {
                "primary".into()
            } else {
                "replica".into()
            };
        }
        if let Some(c) = &mut self.cluster {
            if self.ldap.paging_key.is_none() {
                return Err(
                    "cluster mode needs [ldap] paging_key_file: a file of at least 32 random \
                     bytes, the same on every member (`openssl rand -base64 48 > paging.key`), \
                     or paged LDAP searches cannot work across members"
                        .into(),
                );
            }
            if !cfg!(feature = "raft") {
                return Err("[cluster] needs a build with the `raft` feature".into());
            }
            if let Some(m) = c.max_message_mib
                && !(1..=4096).contains(&m)
            {
                return Err(format!(
                    "cluster.max_message_mib = {m}: give 1 to 4096 (MiB); the default is 64"
                ));
            }
            match self.replication.role.as_str() {
                // The cluster elects its own leader; replicas follow a fixed primary instead.
                "primary" | "auto" => self.replication.role = "primary".into(),
                _ => {
                    return Err(
                        "[cluster] and replication.role = replica cannot be combined".into(),
                    );
                }
            }
            if let Some(p) = &c.secret_file {
                c.secret = Some(read_secret(p)?);
            }
            if c.secret.as_deref().is_none_or(|s| s.len() < 32) {
                return Err(
                    "cluster.secret or secret_file is required (at least 32 characters)".into(),
                );
            }
            if self.api_token.is_none() {
                return Err(
                    "[cluster] needs api_token: members report failed logins to the leader with it"
                        .into(),
                );
            }
            if let Some(p) = &c.ordinal_ids_file {
                // A misspelled table must not read as "no mappings" (the pod would come back
                // under the removed member's id).
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct File {
                    #[serde(default)]
                    ordinal_ids: std::collections::BTreeMap<String, u64>,
                }
                let text = std::fs::read_to_string(p)
                    .map_err(|e| format!("cluster.ordinal_ids_file {}: {e}", p.display()))?;
                let f: File = toml::from_str(&text)
                    .map_err(|e| format!("cluster.ordinal_ids_file {}: {e}", p.display()))?;
                for (ord, id) in f.ordinal_ids {
                    match c.ordinal_ids.get(&ord) {
                        Some(was) if *was != id => {
                            return Err(format!(
                                "cluster.ordinal_ids: ordinal {ord} is {was} in the config but {id} in {}",
                                p.display()
                            ));
                        }
                        _ => {
                            c.ordinal_ids.insert(ord, id);
                        }
                    }
                }
            }
            if c.id.is_none() {
                let host = std::env::var("HOSTNAME").unwrap_or_default();
                if let Some((id, mapped)) = pod_id(&host, &c.ordinal_ids) {
                    c.id = Some(id);
                    // A replacement always joins (`talaan cluster add`): it never forms, and
                    // needs no `members` entry, so the members list (and the pods' config)
                    // stays the same when a mapping is added.
                    c.join |= mapped;
                    c.replacement = mapped;
                }
            }
            let id =
                c.id.ok_or("cluster.id is required (or a host name ending in -<ordinal>)")?;
            // Keys must be the canonical id ("7", not "+7" or "07"): the lookups by `id.to_string()` need it.
            // Two keys can't parse to one id, so the duplicate check names both.
            let mut member_ids = std::collections::BTreeMap::new();
            for k in c.members.keys() {
                let n: u64 = k
                    .parse()
                    .map_err(|_| format!("cluster.members: `{k}` is not a member id"))?;
                if let Some(other) = member_ids.insert(n, k) {
                    return Err(format!(
                        "cluster.members: keys `{other}` and `{k}` both name member id {n}; keep one"
                    ));
                }
                if n.to_string() != *k {
                    return Err(format!(
                        "cluster.members: `{k}` is not a canonical member id; write `{n}`"
                    ));
                }
            }
            // Two pods must never take the same id (two members voting as one).
            let mut ids = std::collections::BTreeMap::new();
            for (ord, new) in &c.ordinal_ids {
                ord.parse::<u64>()
                    .map_err(|_| format!("cluster.ordinal_ids: `{ord}` is not a pod ordinal"))?;
                if let Some(other) = ids.insert(*new, ord.clone()) {
                    return Err(format!(
                        "cluster.ordinal_ids: ordinals {other} and {ord} both map to id {new}"
                    ));
                }
            }
            for (new, ord) in &ids {
                // An unmapped pod keeps ordinal + 1; a mapped id must not be one of those.
                // Pods are 0..members (one member per pod); with `join` and no list, it's up to you.
                let pods = c.members.len() as u64;
                let clash = new
                    .checked_sub(1)
                    .filter(|o| *o < pods)
                    .map(|o| o.to_string())
                    .filter(|o| o != ord && !c.ordinal_ids.contains_key(o));
                if let Some(o) = clash {
                    return Err(format!(
                        "cluster.ordinal_ids: ordinal {ord} maps to id {new}, which pod {o} already has; pick an id no pod uses"
                    ));
                }
            }
            for (k, m) in &c.members {
                let ok = |u: &str, schemes: &[&str]| {
                    schemes.iter().any(|s| {
                        u.strip_prefix(s)
                            .and_then(|r| r.strip_prefix("://"))
                            .is_some_and(|h| !h.is_empty())
                    })
                };
                if !ok(&m.raft_url, &["http", "https"]) || !ok(&m.api_url, &["http", "https"]) {
                    return Err(format!(
                        "cluster.members.{k}: raft_url and api_url must be http:// or https:// URLs"
                    ));
                }
                if !ok(&m.ldap_url, &["ldap", "ldaps"]) {
                    return Err(format!(
                        "cluster.members.{k}: ldap_url must be an ldap:// or ldaps:// URL"
                    ));
                }
            }
            if c.raft_tls_cert.is_some() != c.raft_tls_key.is_some() {
                return Err("cluster.raft_tls_cert and cluster.raft_tls_key go together".into());
            }
            if c.raft_listen.is_none() && (c.raft_tls_cert.is_some() || c.insecure_raft) {
                return Err(
                    "cluster.raft_tls_cert and cluster.insecure_raft are for cluster.raft_listen"
                        .into(),
                );
            }
            let raft_tls = c.raft_listen.is_some()
                && !c.insecure_raft
                && (c.raft_tls_cert.is_some() || self.http.tls_cert.is_some());
            if c.raft_listen.is_some() && !c.insecure_raft && !raft_tls {
                return Err(
                    "cluster.raft_listen serves Raft over TLS: set cluster.raft_tls_cert/raft_tls_key \
                     (or http.tls_cert/tls_key, used by default). Plain Raft carries password hashes \
                     and the cluster secret; only for local tests: cluster.insecure_raft = true"
                        .into(),
                );
            }
            if raft_tls && !cfg!(feature = "ldaps") {
                return Err(
                    "cluster.raft_listen with TLS needs a build with the `ldaps` feature".into(),
                );
            }
            if let Some(l) = &c.raft_listen {
                let a: std::net::SocketAddr = l
                    .parse()
                    .map_err(|e| format!("cluster.raft_listen {l:?}: {e}"))?;
                for (what, other) in [
                    ("http.listen", &self.http.listen),
                    ("ldap.listen", &self.ldap.listen),
                ] {
                    if other
                        .parse::<std::net::SocketAddr>()
                        .is_ok_and(|o| o.port() == a.port())
                    {
                        return Err(format!(
                            "cluster.raft_listen uses port {}, like {what}: Raft needs its own port",
                            a.port()
                        ));
                    }
                }
            } else if c.raft_on_http_port {
                return Err(
                    "cluster.raft_on_http_port needs cluster.raft_listen (the port to move to)"
                        .into(),
                );
            }
            if c.legacy_raft_on_http_port && c.raft_listen.is_some() {
                return Err("cluster.legacy_raft_on_http_port is for clusters without \
                            cluster.raft_listen; while moving, use cluster.raft_on_http_port"
                    .into());
            }
            if c.auth.certs() {
                check_cluster_certs(c)?;
            }
            // Each founding member's raft_url must match how that port speaks: the Raft port is
            // https:// unless insecure_raft; the HTTP port is https:// once http.tls_cert is set
            // (whatever raft_listen says), and serves Raft only without raft_listen or while moving.
            let raft_port = c
                .raft_listen
                .as_deref()
                .and_then(|l| l.parse::<std::net::SocketAddr>().ok())
                .map(|a| a.port());
            let http_port = self
                .http
                .listen
                .parse::<std::net::SocketAddr>()
                .ok()
                .map(|a| a.port());
            for (k, m) in &c.members {
                let (https, port) = url_scheme_port(&m.raft_url);
                if port.is_some() && port == raft_port {
                    if https != raft_tls {
                        return Err(format!(
                            "cluster.members.{k}: raft_url must be {}:// on cluster.raft_listen{}",
                            if raft_tls { "https" } else { "http" },
                            if raft_tls { "" } else { " (insecure_raft)" }
                        ));
                    }
                } else if port.is_some() && port == http_port {
                    if c.raft_listen.is_some() && !c.raft_on_http_port {
                        return Err(format!(
                            "cluster.members.{k}: raft_url names the HTTP port, which no longer serves \
                             Raft (raft_listen is set and raft_on_http_port is false): use the raft_listen port"
                        ));
                    }
                    if !https && self.http.tls_cert.is_some() {
                        return Err(format!(
                            "http.tls_cert makes the HTTP port HTTPS-only, but member {k}'s raft_url is \
                             http:// on it: move Raft to cluster.raft_listen first (finish the move, \
                             raft_on_http_port = false), or use https:// raft_urls"
                        ));
                    }
                }
            }
            if !c.join && !c.members.contains_key(&id.to_string()) {
                return Err(format!(
                    "cluster.members has no entry for this member (id {id})"
                ));
            }
        }
        match self.replication.role.as_str() {
            "primary" => {}
            "replica" => {
                if !cfg!(feature = "replica") {
                    return Err(
                        "replication.role = replica needs a build with the `replica` feature"
                            .into(),
                    );
                }
                let Some(url) = &self.replication.primary_url else {
                    return Err(
                        "a replica needs replication.primary_url (the primary's HTTP URL)".into(),
                    );
                };
                if self.replication.token.is_none() {
                    return Err(
                        "a replica needs replication.token or token_file (the primary's API token)"
                            .into(),
                    );
                }
                if self.replication.primary_ldap_url.is_none() {
                    // http://host:8080 -> ldap://host:3389
                    let host = url
                        .split("://")
                        .nth(1)
                        .unwrap_or(url)
                        .split(['/', ':'])
                        .next()
                        .unwrap_or("");
                    self.replication.primary_ldap_url = Some(format!("ldap://{host}:3389"));
                }
            }
            other => {
                return Err(format!(
                    "replication.role must be primary, replica or auto, not `{other}`"
                ));
            }
        }
        for r in &self.acl {
            r.to_rule()?;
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
            "gateway" => m.gateway,
            "web" => m.web,
            "mcp" => m.mcp,
            "raft" => self.cluster.is_some(),
            _ => false,
        }
    }

    /// Enabled in config and compiled in.
    pub fn active(&self, name: &str) -> bool {
        self.module(name) && MODULES.iter().any(|(n, c)| *n == name && *c)
    }
}

fn yes() -> bool {
    true
}

/// (https?, port) of an http(s) URL; the port defaults to 80/443.
/// Certificate mode (`cluster.auth` = both or certs, design 3.3): Raft only on `raft_listen`, over
/// TLS, with member certificates. Every layout that would serve Raft in plain HTTP, or without the
/// certificate check, is refused here, so plain HTTP cannot carry Raft in this mode.
fn check_cluster_certs(c: &ClusterConfig) -> Result<(), String> {
    let mode = c.auth.as_str();
    let Some(id) = c.cluster_id.as_deref() else {
        return Err(format!(
            "cluster.auth = {mode:?} needs cluster.cluster_id (the cluster's UUID, lowercase)"
        ));
    };
    if !is_lower_uuid(id) {
        return Err(format!("cluster.cluster_id {id:?} is not a lowercase UUID"));
    }
    if c.raft_listen.is_none() {
        return Err(format!(
            "cluster.auth = {mode:?} serves Raft only on cluster.raft_listen over TLS; \
             Raft on the HTTP port is plain HTTP, which this mode refuses"
        ));
    }
    if c.insecure_raft {
        return Err(format!(
            "cluster.auth = {mode:?} refuses cluster.insecure_raft: Raft must be TLS"
        ));
    }
    if c.raft_on_http_port || c.legacy_raft_on_http_port {
        return Err(format!(
            "cluster.auth = {mode:?} refuses raft_on_http_port and legacy_raft_on_http_port: \
             Raft is only on cluster.raft_listen"
        ));
    }
    if c.raft_ca_file.is_none() {
        return Err(format!(
            "cluster.auth = {mode:?} needs cluster.raft_ca_file: the CA that member certificates chain to"
        ));
    }
    if committed_test_root(c) {
        return Err(format!(
            "cluster.raft_ca_file {} is the committed test root (testdata/raft-e2e/ca.pem): its private key \
             was once committed to the repository, so it cannot anchor a cluster; use a CA you control",
            c.raft_ca_file.as_deref().unwrap_or(Path::new("")).display()
        ));
    }
    if c.member_intermediates.is_empty() || c.member_intermediates.len() > 2 {
        return Err("cluster.member_intermediates: give 1 or 2 pins (sha256/<base64>)".into());
    }
    if let Some(p) = c.member_intermediates.iter().find(|p| !is_spki_pin(p)) {
        return Err(format!(
            "cluster.member_intermediates: {p:?} is not a sha256/<base64> pin"
        ));
    }
    for (k, m) in &c.members {
        if !m.raft_url.starts_with("https://") {
            return Err(format!(
                "cluster.members.{k}: raft_url must be https:// in cluster.auth = {mode:?}"
            ));
        }
    }
    // Membership changes are refused in certificate mode, so a member joins only through the founding list.
    if c.join {
        return Err(format!(
            "cluster.auth = {mode:?} refuses cluster.join: membership changes are refused in certificate mode"
        ));
    }
    Ok(())
}

#[cfg(feature = "raft")]
fn committed_test_root(c: &ClusterConfig) -> bool {
    c.raft_ca_file
        .as_deref()
        .is_some_and(crate::raft_certs::is_committed_test_root)
}

#[cfg(not(feature = "raft"))]
fn committed_test_root(_: &ClusterConfig) -> bool {
    false
}

/// `sha256/` and the base64 of a 32-byte digest (44 characters, one `=` at the end).
pub fn is_spki_pin(p: &str) -> bool {
    p.strip_prefix("sha256/").is_some_and(|b| {
        b.len() == 44
            && b.ends_with('=')
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=')
    })
}

/// A lowercase UUID in the 8-4-4-4-12 form.
fn is_lower_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        })
}

pub fn url_scheme_port(u: &str) -> (bool, Option<u16>) {
    let (https, rest) = match u.split_once("://") {
        Some(("https", r)) => (true, r),
        Some((_, r)) => (false, r),
        None => return (false, None),
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    // [v6]:port or host:port
    let port = match host.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || host.starts_with('[') => p.parse().ok(),
        _ => None,
    };
    (https, port.or(Some(if https { 443 } else { 80 })))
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

    #[test]
    fn ordinal_ids_never_give_two_pods_one_id() {
        let base = |ids: &[(&str, u64)]| {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                api_token: Some("x".repeat(32)),
                ..Config::default()
            };
            let m = |n: u64| ClusterMember {
                raft_url: format!("http://t-{n}:8080"),
                ldap_url: format!("ldap://t-{n}:3389"),
                api_url: format!("http://t-{n}:8080"),
            };
            c.cluster = Some(ClusterConfig {
                id: Some(2),
                secret: Some("s".repeat(32)),
                secret_file: None,
                snapshot_every: None,
                max_message_mib: None,
                join: false,
                ordinal_ids: ids.iter().map(|(o, i)| (o.to_string(), *i)).collect(),
                ordinal_ids_file: None,
                replacement: false,
                raft_listen: None,
                raft_tls_cert: None,
                raft_tls_key: None,
                raft_ca_file: None,
                insecure_raft: false,
                forward_writes: true,
                raft_on_http_port: false,
                legacy_raft_on_http_port: true,
                members: [2, 3, 7]
                    .into_iter()
                    .map(|n| (n.to_string(), m(n)))
                    .collect(),
                auth: ClusterAuth::Secret,
                cluster_id: None,
                member_intermediates: Vec::new(),
            });
            c.ldap.paging_key = Some(SecretKey(vec![7; 32]));
            c
        };
        if !cfg!(feature = "raft") {
            return;
        }
        assert!(
            base(&[("0", 7)]).resolve().is_ok(),
            "pod 0 replaced as member 7"
        );
        let e = base(&[("0", 2)]).resolve().unwrap_err();
        assert!(e.contains("maps to id 2, which pod 1 already has"), "{e}");
        let e = base(&[("0", 7), ("1", 7)]).resolve().unwrap_err();
        assert!(e.contains("both map to id 7"), "{e}");

        // From a file (the chart's own ConfigMap), merged with the inline map.
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("cluster-ids.toml");
        std::fs::write(&f, "[ordinal_ids]\n\"0\" = 2\n").unwrap();
        let mut c = base(&[]);
        c.cluster.as_mut().unwrap().ordinal_ids_file = Some(f.clone());
        let e = c.resolve().unwrap_err();
        assert!(
            e.contains("maps to id 2, which pod 1 already has"),
            "file entries are checked: {e}"
        );
        std::fs::write(&f, "[ordinal_ids]\n\"0\" = 7\n").unwrap();
        let mut c = base(&[("0", 7)]);
        c.cluster.as_mut().unwrap().ordinal_ids_file = Some(f.clone());
        assert!(c.resolve().is_ok(), "the same mapping in both is fine");
        let mut c = base(&[("0", 8)]);
        c.cluster.as_mut().unwrap().ordinal_ids_file = Some(f.clone());
        let e = c.resolve().unwrap_err();
        assert!(e.contains("is 8 in the config but 7 in"), "{e}");
        let mut c = base(&[]);
        c.cluster.as_mut().unwrap().ordinal_ids_file = Some(dir.path().join("missing.toml"));
        assert!(c.resolve().is_err(), "a missing file is an error");
        for wrong in [
            "[ordinal_id]\n\"0\" = 7\n",
            "[cluster.ordinal_ids]\n\"0\" = 7\n",
        ] {
            std::fs::write(&f, wrong).unwrap();
            let mut c = base(&[]);
            c.cluster.as_mut().unwrap().ordinal_ids_file = Some(f.clone());
            assert!(
                c.resolve().is_err(),
                "a misspelled table is an error: {wrong}"
            );
        }
        std::fs::write(&f, "").unwrap();
        let mut c = base(&[]);
        c.cluster.as_mut().unwrap().ordinal_ids_file = Some(f);
        assert!(c.resolve().is_ok(), "an empty file: no mappings");
    }

    #[test]
    fn member_keys_are_unique_canonical_ids() {
        let base = |keys: &[&str]| {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                api_token: Some("x".repeat(32)),
                ..Config::default()
            };
            c.ldap.paging_key = Some(SecretKey::for_tests());
            let m = |n: &str| ClusterMember {
                raft_url: format!("http://t-{n}:8080"),
                ldap_url: format!("ldap://t-{n}:3389"),
                api_url: format!("http://t-{n}:8080"),
            };
            c.cluster = Some(ClusterConfig {
                id: Some(7),
                secret: Some("s".repeat(32)),
                secret_file: None,
                snapshot_every: None,
                max_message_mib: None,
                join: false,
                ordinal_ids: Default::default(),
                ordinal_ids_file: None,
                replacement: false,
                raft_listen: None,
                raft_tls_cert: None,
                raft_tls_key: None,
                raft_ca_file: None,
                insecure_raft: false,
                forward_writes: true,
                raft_on_http_port: false,
                legacy_raft_on_http_port: true,
                members: keys.iter().map(|k| (k.to_string(), m(k))).collect(),
                auth: ClusterAuth::Secret,
                cluster_id: None,
                member_intermediates: Vec::new(),
            });
            c
        };
        if !cfg!(feature = "raft") {
            return;
        }
        assert!(base(&["7", "8"]).resolve().is_ok(), "valid ids load");
        for dup in [["7", "+7"], ["07", "7"]] {
            let e = base(&dup).resolve().unwrap_err();
            assert!(
                e.contains(&format!("`{}`", dup[0])) && e.contains(&format!("`{}`", dup[1])),
                "names both keys: {e}"
            );
        }
        let e = base(&["7", "x8"]).resolve().unwrap_err();
        assert!(e.contains("`x8` is not a member id"), "{e}");
        let e = base(&["+8"]).resolve().unwrap_err();
        assert!(
            e.contains("`+8` is not a canonical member id; write `8`"),
            "{e}"
        );
        // a lone non-canonical key next to valid ones, and this member's own id as `07`
        let e = base(&["07", "8"]).resolve().unwrap_err();
        assert!(
            e.contains("`07` is not a canonical member id; write `7`"),
            "{e}"
        );
        let e = base(&["7", "08"]).resolve().unwrap_err();
        assert!(
            e.contains("`08` is not a canonical member id; write `8`"),
            "{e}"
        );
    }

    #[test]
    fn max_message_mib_defaults_to_64_and_is_bounded() {
        let c: ClusterConfig = toml::from_str("").unwrap();
        assert_eq!(c.max_message_bytes(), 64 * 1024 * 1024);
        let c: ClusterConfig = toml::from_str("max_message_mib = 256").unwrap();
        assert_eq!(c.max_message_bytes(), 256 * 1024 * 1024);
        for bad in [0, 4097] {
            let mut cfg = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            cfg.cluster = Some(
                toml::from_str(&format!(
                    "max_message_mib = {bad}\nsecret = \"{}\"",
                    "s".repeat(32)
                ))
                .unwrap(),
            );
            cfg.ldap.paging_key = Some(SecretKey(vec![7; 32]));
            let e = cfg.resolve().unwrap_err();
            assert!(e.contains("max_message_mib"), "{bad}: {e}");
        }
    }

    #[test]
    fn web_session_secret_must_not_be_empty() {
        let dir = tempfile::tempdir().unwrap();
        let with = |content: &[u8]| {
            let f = dir.path().join("web.key");
            std::fs::write(&f, content).unwrap();
            set_mode(&f, 0o600);
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            c.web.session_secret_file = Some(f);
            c.resolve()
                .map(|_| c.web.session_secret.unwrap().bytes().to_vec())
        };
        // Empty, whitespace-only or under 32 bytes (0.6.0): guessable from one cookie, refused.
        let (k15, k31) = ("k".repeat(15), format!("  {}  \n", "k".repeat(31)));
        for weak in [&b""[..], b"\n", b"   \r\n", k15.as_bytes(), k31.as_bytes()] {
            let e = with(weak).unwrap_err();
            assert!(e.contains("under 32 bytes"), "{weak:?}: {e}");
        }
        // Trimmed, so a trailing newline from `echo` or an editor doesn't change the key.
        let k32 = format!("{}\n", "k".repeat(32));
        assert_eq!(with(k32.as_bytes()).unwrap(), "k".repeat(32).as_bytes());
        // Raw random bytes (not UTF-8), as `head -c 48 /dev/urandom` writes, are a valid key.
        let raw: Vec<u8> = (0..48u8).map(|i| i.wrapping_mul(37) | 0x80).collect();
        assert_eq!(with(&raw).unwrap(), raw);
    }

    #[test]
    fn secret_key_debug_never_prints_the_bytes() {
        let k = SecretKey(b"0123456789abcdef0123456789abcdef".to_vec());
        assert_eq!(format!("{k:?}"), "SecretKey(<redacted>)");
        let web = WebUiConfig {
            session_secret: Some(k),
            ..WebUiConfig::default()
        };
        assert!(!format!("{web:?}").contains("0123456789abcdef"));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_that_is_a_fifo_is_refused_without_blocking_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("paging.key");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&f)
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = std::sync::mpsc::channel();
        // No writer ever opens the FIFO: a blocking open would hang this thread, so bound the wait.
        std::thread::spawn(move || {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            c.ldap.paging_key_file = Some(f);
            let _ = tx.send(c.resolve());
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("resolve blocked on a FIFO key file");
        assert!(r.unwrap_err().contains("not a regular file"));
    }

    #[test]
    fn ldap_paging_key_file_is_checked_and_required_in_cluster_mode() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("paging.key");
        let base = || Config {
            admin_password: Some("long-enough-pass".into()),
            ..Config::default()
        };
        // Under 32 bytes: refused, as the session key is.
        std::fs::write(&f, "k".repeat(16)).unwrap();
        set_mode(&f, 0o600);
        let mut c = base();
        c.ldap.paging_key_file = Some(f.clone());
        assert!(c.resolve().unwrap_err().contains("under 32 bytes"));
        // Trimmed and kept; the Debug output never shows the bytes.
        std::fs::write(&f, format!("{}\n", "k".repeat(32))).unwrap();
        set_mode(&f, 0o600);
        let mut c = base();
        c.ldap.paging_key_file = Some(f.clone());
        c.resolve().unwrap();
        assert_eq!(
            c.ldap.paging_key.as_ref().unwrap().bytes(),
            "k".repeat(32).as_bytes()
        );
        assert!(!format!("{:?}", c.ldap).contains(&"k".repeat(32)));
        // Cluster mode without the file: refused, with a clear message.
        let cluster = |extra: &str| -> Config {
            toml::from_str(&format!(
                "{extra}[cluster]\nsecret = \"{}\"\n",
                "s".repeat(32)
            ))
            .unwrap()
        };
        let mut c = cluster("");
        c.admin_password = Some("long-enough-pass".into());
        let e = c.resolve().unwrap_err();
        assert!(
            e.contains("cluster mode needs [ldap] paging_key_file"),
            "{e}"
        );
        // Cluster mode with the file: that check passes (other checks may still apply).
        let mut c = cluster(&format!(
            "[ldap]\npaging_key_file = {:?}\n",
            f.display().to_string()
        ));
        c.admin_password = Some("long-enough-pass".into());
        if let Err(e) = c.resolve() {
            assert!(!e.contains("paging_key_file"), "{e}");
        }
    }

    #[cfg(unix)]
    fn set_mode(p: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn set_mode(_: &std::path::Path, _: u32) {}

    #[cfg(unix)]
    #[test]
    fn web_session_secret_file_permissions_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("web.key");
        std::fs::write(&f, "k".repeat(64)).unwrap();
        let check = |mode: u32| {
            set_mode(&f, mode);
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            c.web.session_secret_file = Some(f.clone());
            c.resolve().map(|_| ())
        };
        // Owner-only, or group read only (a Kubernetes fsGroup mount): accepted.
        assert!(check(0o400).is_ok());
        assert!(check(0o440).is_ok());
        // World-readable, group-writable: refused before the key is used.
        assert!(check(0o644).unwrap_err().contains("other users"));
        assert!(check(0o660).is_err());
        // Too big for a key: refused before it is read.
        std::fs::write(&f, vec![b'k'; 5000]).unwrap();
        set_mode(&f, 0o600);
        assert!(check(0o600).unwrap_err().contains("4 KiB"));
    }

    #[cfg(unix)]
    #[test]
    fn ldap_paging_key_file_permissions_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("paging.key");
        std::fs::write(&f, "k".repeat(64)).unwrap();
        let check = |mode: u32| {
            set_mode(&f, mode);
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            c.ldap.paging_key_file = Some(f.clone());
            c.resolve().map(|_| ())
        };
        // Owner-only, or group read only (a Kubernetes fsGroup mount): accepted.
        assert!(check(0o400).is_ok());
        assert!(check(0o600).is_ok());
        assert!(check(0o440).is_ok());
        // Readable by others, or group-writable: refused.
        assert!(check(0o644).unwrap_err().contains("other users"));
        assert!(check(0o604).unwrap_err().contains("other users"));
        assert!(check(0o660).is_err());
        // Too big for a key: refused before it is read.
        std::fs::write(&f, vec![b'k'; 5000]).unwrap();
        set_mode(&f, 0o600);
        assert!(check(0o600).unwrap_err().contains("4 KiB"));
    }

    #[cfg(unix)]
    #[test]
    fn paging_and_session_keys_must_differ() {
        let dir = tempfile::tempdir().unwrap();
        let paging = dir.path().join("paging.key");
        let session = dir.path().join("web.key");
        let same = "k".repeat(40);
        std::fs::write(&paging, &same).unwrap();
        std::fs::write(&session, &same).unwrap();
        set_mode(&paging, 0o600);
        set_mode(&session, 0o600);
        let check = || {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                ..Config::default()
            };
            c.ldap.paging_key_file = Some(paging.clone());
            c.web.session_secret_file = Some(session.clone());
            c.resolve().map(|_| ())
        };
        assert!(check().unwrap_err().contains("hold the same key"));
        // Different bytes: this check passes.
        std::fs::write(&session, "j".repeat(40)).unwrap();
        let e = check();
        assert!(
            e.as_ref().err().is_none_or(|m| !m.contains("same key")),
            "{e:?}"
        );
    }

    #[test]
    fn the_tailwind_ui_needs_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let with = |toml_web: &str| {
            let mut c: Config =
                toml::from_str(&format!("suffix = \"dc=x\"\n[web]\n{toml_web}")).unwrap();
            c.admin_password = Some("long-enough-pass".into());
            c.resolve().map(|_| c.web.ui)
        };
        assert_eq!(with("").unwrap(), WebUi::Classic);
        let e = with("ui = \"tailwind\"").unwrap_err();
        assert!(e.contains("needs web.assets_dir"), "{e}");
        // A TOML literal string ('…'): a Windows path's backslashes stay as they are.
        let d = dir.path().display();
        let e = with(&format!("ui = \"tailwind\"\nassets_dir = '{d}'")).unwrap_err();
        assert!(e.contains("no index.html"), "{e}");
        std::fs::write(dir.path().join("index.html"), "<div id=root></div>").unwrap();
        assert_eq!(
            with(&format!("ui = \"tailwind\"\nassets_dir = '{d}'")).unwrap(),
            WebUi::Tailwind
        );
        assert!(toml::from_str::<Config>("suffix = \"dc=x\"\n[web]\nui = \"fancy\"").is_err());
        // The same typo in the environment is an error too, not a silent fallback to classic.
        let mut c: Config = toml::from_str("suffix = \"dc=x\"").unwrap();
        c.admin_password = Some("long-enough-pass".into());
        c.apply_env(|k| (k == "TALAAN_WEB_UI").then(|| "tailwnd".to_string()));
        let e = c.resolve().unwrap_err();
        assert!(
            e.contains("TALAAN_WEB_UI must be classic or tailwind"),
            "{e}"
        );
    }

    #[test]
    fn limits_parse_and_exempt_must_be_dns() {
        let mut c: Config = toml::from_str(
            "suffix = \"dc=a\"\n[limits]\nmax_search_entries = 0\nexempt = [\"cn=sync,dc=a\"]",
        )
        .unwrap();
        c.admin_password = Some("long-enough-pass".into());
        c.resolve().unwrap();
        assert_eq!(c.limits.max_search_entries, 0, "0 = unlimited");
        // The others keep 0.6.0's defaults (on, core's recommended values).
        assert_eq!(c.limits.max_paged_entries, 50_000);
        assert_eq!(c.limits.search_time_limit_ms, 10_000);
        let d: Config = toml::from_str("").unwrap();
        assert_eq!(
            d.limits.max_search_entries, 5_000,
            "on by default from 0.6.0"
        );
        assert_eq!(c.limits.hash_wait_ms, 2_000);
        c.limits.exempt = vec!["not a dn".into()];
        assert!(c.resolve().unwrap_err().contains("limits.exempt"));
    }

    #[test]
    fn certificate_mode_refuses_every_plain_http_layout() {
        if !cfg!(feature = "raft") {
            return;
        }
        // The pin of the test intermediate (testdata/raft-e2e), in the form the config takes.
        const PIN: &str = "sha256/ti3gJHLbSbpgrEwfxQkad4vfmS1PeVn1Yga+DHPCJgI=";
        assert!(is_spki_pin(PIN));
        let base = || {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                api_token: Some("x".repeat(32)),
                ..Config::default()
            };
            c.ldap.paging_key = Some(SecretKey::for_tests());
            c.http.listen = "0.0.0.0:8080".into();
            c.ldap.listen = "0.0.0.0:3389".into();
            c.cluster = Some(ClusterConfig {
                id: Some(1),
                secret: Some("s".repeat(32)),
                secret_file: None,
                snapshot_every: None,
                max_message_mib: None,
                join: false,
                ordinal_ids: Default::default(),
                ordinal_ids_file: None,
                replacement: false,
                raft_listen: Some("0.0.0.0:7946".into()),
                raft_tls_cert: Some("/x/raft.pem".into()),
                raft_tls_key: Some("/x/raft.key".into()),
                raft_ca_file: Some("/x/ca.pem".into()),
                insecure_raft: false,
                forward_writes: true,
                raft_on_http_port: false,
                legacy_raft_on_http_port: false,
                members: [(1, "https://t-1:7946")]
                    .into_iter()
                    .map(|(n, u)| {
                        (
                            n.to_string(),
                            ClusterMember {
                                raft_url: u.into(),
                                ldap_url: "ldap://t-1:3389".into(),
                                api_url: "https://t-1:8080".into(),
                            },
                        )
                    })
                    .collect(),
                auth: ClusterAuth::Certs,
                cluster_id: Some("6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10".into()),
                member_intermediates: vec![PIN.into()],
            });
            c
        };
        base()
            .resolve()
            .expect("the certificate layout is accepted");
        let refuse = |edit: fn(&mut ClusterConfig), want: &str| {
            let mut c = base();
            edit(c.cluster.as_mut().unwrap());
            let e = c.resolve().unwrap_err();
            assert!(e.contains(want), "expected {want:?}: {e}");
        };
        refuse(
            |c| {
                c.raft_listen = None;
                c.raft_tls_cert = None;
                c.raft_tls_key = None;
            },
            "serves Raft only on cluster.raft_listen",
        );
        refuse(|c| c.insecure_raft = true, "insecure_raft");
        refuse(|c| c.raft_on_http_port = true, "refuses raft_on_http_port");
        refuse(
            |c| c.legacy_raft_on_http_port = true,
            "legacy_raft_on_http_port",
        );
        refuse(|c| c.raft_ca_file = None, "raft_ca_file");
        let mut c = base();
        c.cluster.as_mut().unwrap().raft_ca_file =
            Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/raft-e2e/ca.pem"));
        let e = c.resolve().unwrap_err();
        assert!(e.contains("committed test root"), "{e}");
        refuse(|c| c.cluster_id = None, "cluster_id");
        refuse(
            |c| c.cluster_id = Some("6F1C2F5E-8D7A-4C3B-9A21-0E5D7B8C9A10".into()),
            "lowercase UUID",
        );
        refuse(|c| c.member_intermediates.clear(), "member_intermediates");
        refuse(
            |c| c.member_intermediates = vec!["sha256/short".into()],
            "not a sha256",
        );
        refuse(
            |c| c.members.get_mut("1").unwrap().raft_url = "http://t-1:7946".into(),
            "must be https",
        );
        refuse(|c| c.join = true, "refuses cluster.join");
    }

    #[test]
    fn raft_listen_tls_and_https_in_a_cluster() {
        if !cfg!(feature = "raft") {
            return;
        }
        /// One way to set up a cluster's Raft, and the founding members' raft_url pattern.
        #[derive(Clone, Copy)]
        struct S<'a> {
            raft_listen: Option<&'a str>,
            on_http: bool,
            http_tls: bool,
            raft_cert: bool,
            insecure: bool,
            legacy: bool,
            raft_url: &'a str,
        }
        let cfg = |s: S| {
            let mut c = Config {
                admin_password: Some("long-enough-pass".into()),
                api_token: Some("x".repeat(32)),
                ..Config::default()
            };
            c.http.listen = "0.0.0.0:8080".into();
            c.ldap.listen = "0.0.0.0:3389".into();
            if s.http_tls {
                c.http.tls_cert = Some("/x/cert.pem".into());
                c.http.tls_key = Some("/x/key.pem".into());
            }
            let m = |n: u64| ClusterMember {
                raft_url: s.raft_url.replace("{n}", &n.to_string()),
                ldap_url: format!("ldap://t-{n}:3389"),
                api_url: format!("https://t-{n}:8080"),
            };
            c.cluster = Some(ClusterConfig {
                id: Some(1),
                secret: Some("s".repeat(32)),
                secret_file: None,
                snapshot_every: None,
                max_message_mib: None,
                join: false,
                ordinal_ids: Default::default(),
                ordinal_ids_file: None,
                replacement: false,
                raft_listen: s.raft_listen.map(str::to_string),
                raft_tls_cert: s.raft_cert.then(|| "/x/raft.pem".into()),
                raft_tls_key: s.raft_cert.then(|| "/x/raft.key".into()),
                raft_ca_file: None,
                insecure_raft: s.insecure,
                forward_writes: true,
                raft_on_http_port: s.on_http,
                legacy_raft_on_http_port: s.legacy,
                members: [1, 2, 3]
                    .into_iter()
                    .map(|n| (n.to_string(), m(n)))
                    .collect(),
                auth: ClusterAuth::Secret,
                cluster_id: None,
                member_intermediates: Vec::new(),
            });
            c.ldap.paging_key = Some(SecretKey(vec![7; 32]));
            c
        };
        let err = |s: S| cfg(s).resolve().unwrap_err();
        let ok = |s: S| cfg(s).resolve().unwrap();
        let tls = S {
            raft_listen: Some("0.0.0.0:7946"),
            on_http: false,
            http_tls: true,
            raft_cert: false,
            insecure: false,
            legacy: false,
            raft_url: "https://t-{n}:7946",
        };
        // The 0.5 target: HTTPS, Raft over TLS on its own port with the same certificate.
        ok(tls);
        // Moving a 0.4 cluster: Raft TLS on 7946 with its own cert while 8080 still serves plain Raft.
        ok(S {
            http_tls: false,
            raft_cert: true,
            on_http: true,
            ..tls
        });
        ok(S {
            http_tls: false,
            raft_cert: true,
            on_http: true,
            raft_url: "http://t-{n}:8080",
            ..tls
        });
        // 0.4 style: Raft on the plain HTTP port still starts in 0.5.x (with a warning), with or
        // without the legacy flag; over HTTPS on it too.
        let plain = S {
            raft_listen: None,
            http_tls: false,
            raft_url: "http://t-{n}:8080",
            ..tls
        };
        ok(plain);
        ok(S {
            legacy: true,
            ..plain
        });
        assert!(
            err(S {
                legacy: true,
                ..tls
            })
            .contains("is for clusters without")
        );
        ok(S {
            raft_listen: None,
            raft_url: "https://t-{n}:8080",
            ..tls
        });
        // Plain raft_listen only when asked for.
        ok(S {
            http_tls: false,
            insecure: true,
            raft_url: "http://t-{n}:7946",
            ..tls
        });
        let e = err(S {
            http_tls: false,
            raft_url: "http://t-{n}:7946",
            ..tls
        });
        assert!(e.contains("insecure_raft = true"), "plain raft_listen: {e}");
        let e = err(S {
            raft_url: "http://t-{n}:7946",
            ..tls
        });
        assert!(e.contains("must be https://"), "TLS port, http:// url: {e}");
        let e = err(S {
            http_tls: false,
            insecure: true,
            ..tls
        });
        assert!(
            e.contains("must be http://"),
            "plain port, https:// url: {e}"
        );
        // HTTPS on the HTTP port with an http:// raft_url on it: refused, raft_listen or not.
        let e = err(S {
            raft_listen: None,
            raft_url: "http://t-{n}:8080",
            ..tls
        });
        assert!(e.contains("HTTPS-only"), "{e}");
        let e = err(S {
            on_http: true,
            raft_url: "http://t-{n}:8080",
            ..tls
        });
        assert!(e.contains("HTTPS-only"), "while moving: {e}");
        // The HTTP port no longer serves Raft once the move is done.
        let e = err(S {
            raft_url: "https://t-{n}:8080",
            ..tls
        });
        assert!(e.contains("no longer serves"), "{e}");
        let e = err(S {
            raft_listen: None,
            on_http: true,
            raft_url: "http://t-{n}:8080",
            http_tls: false,
            ..tls
        });
        assert!(e.contains("needs cluster.raft_listen"), "{e}");
        let e = err(S {
            raft_listen: None,
            insecure: true,
            http_tls: false,
            raft_url: "http://t-{n}:8080",
            ..tls
        });
        assert!(e.contains("are for cluster.raft_listen"), "{e}");
        let e = err(S {
            raft_listen: Some("0.0.0.0:8080"),
            ..tls
        });
        assert!(e.contains("like http.listen"), "{e}");
        let e = err(S {
            raft_listen: Some("0.0.0.0:3389"),
            ..tls
        });
        assert!(e.contains("like ldap.listen"), "{e}");
        let e = err(S {
            raft_listen: Some("not an address"),
            ..tls
        });
        assert!(e.contains("cluster.raft_listen"), "{e}");
    }

    #[test]
    fn url_scheme_and_port() {
        assert_eq!(url_scheme_port("https://a:7946"), (true, Some(7946)));
        assert_eq!(
            url_scheme_port("http://a.b.svc:8080/x"),
            (false, Some(8080))
        );
        assert_eq!(url_scheme_port("https://a"), (true, Some(443)));
        assert_eq!(url_scheme_port("http://[::1]:7946"), (false, Some(7946)));
        assert_eq!(url_scheme_port("http://[::1]"), (false, Some(80)));
        assert_eq!(url_scheme_port("nope"), (false, None));
    }

    #[test]
    fn a_mapped_pod_is_a_replacement() {
        let ids: std::collections::BTreeMap<String, u64> = [("0".to_string(), 7)].into();
        assert_eq!(pod_id("talaan-0", &ids), Some((7, true)));
        assert_eq!(pod_id("talaan-2", &ids), Some((3, false)));
        assert_eq!(pod_id("my-talaan-12", &ids), Some((13, false)));
        assert_eq!(pod_id("talaan", &ids), None);
    }

    #[test]
    fn proxy_listeners_are_checked() {
        let mut c = Config {
            admin_password: Some("long-enough-pass".into()),
            ..Config::default()
        };
        assert_eq!(
            c.proxy.listeners,
            vec!["ldap".to_string()],
            "HTTP is opt-in"
        );
        c.proxy.listeners = vec!["ldap".into(), "smtp".into()];
        assert!(c.resolve().unwrap_err().contains("`smtp`"));
    }
}

#[cfg(test)]
mod account_state_tests {
    use super::*;

    #[test]
    fn admin_only_account_state_is_on_by_default_and_rules_that_write_it_are_found() {
        let c: Config = toml::from_str("").unwrap();
        assert!(c.access.admin_only_account_state, "on from 0.6.0");
        assert!(!c.rules_write_account_state());
        let off: Config = toml::from_str("[access]\nadmin_only_account_state = false\n").unwrap();
        assert!(!off.access.admin_only_account_state);
        let rule = |allow: &str, attrs: &str| -> Config {
            toml::from_str(&format!(
                "[[acl]]\nsubtree = \"ou=people,dc=x\"\nwho = \"group:cn=helpdesk,dc=x\"\nallow = [{allow}]\n{attrs}"
            ))
            .unwrap()
        };
        assert!(
            rule("\"write\"", "").rules_write_account_state(),
            "write on every attribute"
        );
        assert!(
            rule("\"write\"", "attributes = [\"pwdaccountlockedtime\"]")
                .rules_write_account_state()
        );
        assert!(!rule("\"write\"", "attributes = [\"mail\"]").rules_write_account_state());
        assert!(!rule("\"read\"", "").rules_write_account_state());
    }
}

#[cfg(test)]
mod hsts_tests {
    use super::*;

    #[test]
    fn hsts_only_over_https_and_as_configured() {
        let mut h = HttpConfig::default();
        assert_eq!(h.hsts(), None, "plain HTTP never sends HSTS");
        h.tls_cert = Some("cert.pem".into());
        assert_eq!(h.hsts().as_deref(), Some("max-age=31536000"));
        h.hsts_include_subdomains = true;
        h.hsts_preload = true;
        assert_eq!(
            h.hsts().as_deref(),
            Some("max-age=31536000; includeSubDomains; preload")
        );
        h.hsts_max_age = 0;
        assert_eq!(h.hsts(), None, "0 turns it off");
        // preload without includeSubDomains or a year is refused at start-up.
        let mut c: Config =
            toml::from_str("suffix = \"dc=x\"\n[http]\nhsts_preload = true\n").unwrap();
        c.admin_password = Some("long-enough-pass".into());
        assert!(c.resolve().unwrap_err().contains("hsts_preload"));
        let mut c = Config::default();
        c.apply_env(|k| (k == "TALAAN_HTTP_HSTS_MAX_AGE").then(|| "600".to_string()));
        assert_eq!(c.http.hsts_max_age, 600);
    }
}

#[cfg(test)]
mod data_dir_tests {
    use super::*;

    #[test]
    fn data_dir_precedence_env_file_default_dot_data() {
        let dir = tempfile::tempdir().unwrap();
        let with_file = dir.path().join("with.toml");
        std::fs::write(&with_file, "suffix = \"dc=x\"\ndata_dir = \"/from/file\"\n").unwrap();
        let without = dir.path().join("without.toml");
        std::fs::write(&without, "suffix = \"dc=x\"\n").unwrap();
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let both: &[(&str, &str)] = &[
            ("TALAAN_DATA_DIR", "/from/env"),
            ("TALAAN_DEFAULT_DATA_DIR", "/image"),
        ];
        let image: &[(&str, &str)] = &[("TALAAN_DEFAULT_DATA_DIR", "/image")];
        let none: &[(&str, &str)] = &[];
        let read = |p: &Path, e: &'static [(&'static str, &'static str)]| {
            let c = Config::read_with(Some(p), env(e)).unwrap();
            (c.data_dir.display().to_string(), c.data_dir_source)
        };
        // TALAAN_DATA_DIR wins over everything.
        assert_eq!(
            read(&with_file, both),
            ("/from/env".into(), "TALAAN_DATA_DIR".into())
        );
        // The file beats the image's default (the bug: the image's TALAAN_DATA_DIR overrode it).
        let (d, src) = read(&with_file, image);
        assert_eq!(d, "/from/file");
        assert!(src.starts_with("the config file"), "{src}");
        // No data_dir in the file: the image's default, else ./data.
        assert_eq!(
            read(&without, image),
            ("/image".into(), "TALAAN_DEFAULT_DATA_DIR".into())
        );
        assert_eq!(read(&without, none), ("./data".into(), "default".into()));
        let c = Config::read_with(None, env(image)).unwrap();
        assert_eq!(c.data_dir, Path::new("/image"));
    }
}

#[cfg(test)]
mod password_config_tests {
    use super::*;

    #[test]
    fn password_section_defaults_parse_and_bounds() {
        let c: Config = toml::from_str("").unwrap();
        let p = c.password.policy();
        assert_eq!(
            (p.min_length, p.max_length, p.require_classes, p.forbid_uid),
            (8, 1024, 0, false)
        );
        assert_eq!(c.password.cost(), talaan_core::Argon2Cost::MIN);
        c.password.validate().unwrap();
        let c: Config = toml::from_str(
            "[password]\nmin_length = 12\nrequire_classes = 3\nforbid_uid = true\nargon2_memory_kib = 65536\nargon2_iterations = 3\n",
        )
        .unwrap();
        c.password.validate().unwrap();
        assert_eq!(c.password.policy().min_length, 12);
        let bad = |t: &str| {
            toml::from_str::<Config>(t)
                .unwrap()
                .password
                .validate()
                .unwrap_err()
        };
        assert!(bad("[password]\nargon2_memory_kib = 8192\n").contains("can only be raised"));
        assert!(bad("[password]\nargon2_iterations = 11\n").contains("above the maximum"));
        assert!(
            bad("[password]\nmax_length = 4\nmin_length = 4\n")
                .contains("max_length must be at least 8")
        );
        // [gateway] change_password_url: an http(s) URL or a path, else refused at start-up.
        let gw = |u: &str| {
            GatewayConfig {
                change_password_url: Some(u.into()),
                ..Default::default()
            }
            .validate()
        };
        assert!(gw("https://id.example.org/ui/change-password").is_ok());
        assert!(gw("/ui/change-password").is_ok());
        for bad in [
            "id.example.org/x",
            "https://x/a b",
            "/x\n",
            "javascript:alert(1)",
            "//evil.example/x",
            "/\\evil.example/x",
        ] {
            assert!(
                gw(bad).unwrap_err().contains("change_password_url"),
                "{bad}"
            );
        }
        // Must change at next login: enforced by default; marking every reset needs it.
        let d: Config = toml::from_str("").unwrap();
        assert!(d.password.enforce_must_change && !d.password.must_change_after_reset);
        assert!(
            bad("[password]\nenforce_must_change = false\nmust_change_after_reset = true\n")
                .contains("needs enforce_must_change")
        );
        assert!(
            toml::from_str::<Config>("[password]\nlanes = 2\n").is_err(),
            "unknown keys refused"
        );
    }

    #[test]
    fn gateway_group_dns_header_values_parse_and_unknown_is_refused() {
        let form = |v: &str| {
            toml::from_str::<Config>(&format!("[gateway]\ngroup_dns_header = \"{v}\"\n"))
                .map(|c| c.gateway.group_dns_header)
        };
        assert_eq!(form("semicolon").unwrap(), GroupDnsHeader::Semicolon);
        assert_eq!(form("json").unwrap(), GroupDnsHeader::Json);
        assert_eq!(form("repeated").unwrap(), GroupDnsHeader::Repeated);
        let d: Config = toml::from_str("").unwrap();
        assert_eq!(d.gateway.group_dns_header, GroupDnsHeader::Semicolon);
        let e = form("xml").unwrap_err().to_string();
        assert!(
            e.contains("unknown variant") && e.contains("`semicolon`, `json`, `repeated`"),
            "{e}"
        );
        assert!(form("JSON").is_err(), "values are lowercase");
    }
}
