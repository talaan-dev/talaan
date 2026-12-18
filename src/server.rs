//! Composition root: open the store, attach the enabled modules, start the listeners.

use crate::config::Config;
#[cfg(feature = "raft")]
use crate::raft_certs;
#[cfg(feature = "raft")]
use openraft::rt::WatchReceiver;
use std::net::SocketAddr;
use std::sync::Arc;
use talaan_core::{BindPolicy, Directory, EntryStore, EventSink, NoObserver, Observer};
use talaan_store_redb::{DEFAULT_INDEXED, RedbStore};
use tokio::net::TcpListener;

/// The first talaan release that carries talaan-raft 0.7.0 (certificates): the version gate's minimum
/// A member on an older release counts as old for Revokes and joins.
#[cfg(feature = "raft")]
const RAFT_MIN_RELEASE: &str = "0.8.0";

pub struct Running {
    pub ldap_addr: SocketAddr,
    pub ldaps_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    /// `[cluster] raft_listen`, when set.
    pub raft_addr: Option<SocketAddr>,
    pub directory: Arc<Directory>,
    /// The LDAP paging state: its key, and `fallbacks()` (pages read from history).
    pub paging: Arc<talaan_ldap::Paging>,
    /// This member's Raft cluster (tests revoke through it), when clustered.
    #[cfg(feature = "raft")]
    pub cluster: Option<Arc<talaan_raft::Cluster>>,
}

async fn bind(addr: &str) -> Result<TcpListener, String> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("listen {addr}: {e}"))
}

#[cfg(feature = "gateway")]
fn gateway_group_dns_header(form: crate::config::GroupDnsHeader) -> talaan_gateway::GroupDnsHeader {
    use crate::config::GroupDnsHeader as Form;
    match form {
        Form::Semicolon => talaan_gateway::GroupDnsHeader::Semicolon,
        Form::Json => talaan_gateway::GroupDnsHeader::Json,
        Form::Repeated => talaan_gateway::GroupDnsHeader::Repeated,
    }
}

pub fn store_path(cfg: &Config) -> std::path::PathBuf {
    cfg.data_dir.join("talaan.redb")
}

/// Open the data file with the configured indexes.
pub fn open_store(cfg: &Config) -> Result<RedbStore, String> {
    let attrs: Vec<String> = match &cfg.index.attributes {
        Some(a) => a.clone(),
        None => DEFAULT_INDEXED.iter().map(|s| s.to_string()).collect(),
    };
    let attrs: Vec<&str> = attrs.iter().map(String::as_str).collect();
    let path = store_path(cfg);
    // Name the file and where data_dir came from: a wrong or unwritable data_dir is the usual cause.
    RedbStore::open_with(&path, &attrs).map_err(|e| {
        format!(
            "{}: {} (data_dir from {})",
            path.display(),
            e.0,
            cfg.data_dir_source
        )
    })
}

/// Forwards talaan-raft's state machine timings to the metrics registry.
#[cfg(all(feature = "raft", feature = "metrics"))]
struct RaftTimings(Arc<talaan_metrics::Metrics>);

#[cfg(all(feature = "raft", feature = "metrics"))]
impl talaan_raft::Observer for RaftTimings {
    fn apply(&self, kind: &str, seconds: f64) {
        self.0.raft_apply(kind, seconds);
    }
    fn lock_wait(&self, op: &str, seconds: f64) {
        self.0.raft_lock_wait(op, seconds);
    }
    fn lock_hold(&self, section: &str, seconds: f64) {
        self.0.raft_lock_hold(section, seconds);
    }
    fn snapshot_build(&self, seconds: f64, body_bytes: usize) {
        self.0.raft_snapshot_build(seconds, body_bytes);
    }
    // snapshot_build_failed stays the trait's no-op: talaan-metrics 0.4.6 has no failed-build series.
}

/// A test seam: sees the path and headers of every request on the Raft routes before admission.
#[cfg(all(feature = "raft", feature = "test-hooks"))]
#[derive(Clone)]
pub struct RaftObserver(pub Arc<RaftObserveFn>);

/// The callback type behind [`RaftObserver`].
#[cfg(all(feature = "raft", feature = "test-hooks"))]
pub type RaftObserveFn = dyn Fn(&str, &axum::http::HeaderMap) + Send + Sync;

#[cfg(all(feature = "raft", feature = "test-hooks"))]
impl std::fmt::Debug for RaftObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RaftObserver")
    }
}

/// Wraps this member's Raft routes in the test observer, when a test set one.
#[cfg(all(feature = "raft", feature = "test-hooks"))]
fn observe(routes: axum::Router, start: &StartOptions) -> axum::Router {
    match start.raft_observer.clone() {
        Some(RaftObserver(seen)) => routes.layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let seen = seen.clone();
                async move {
                    seen(req.uri().path(), req.headers());
                    next.run(req).await
                }
            },
        )),
        None => routes,
    }
}

/// Without the test hooks there is no observer.
#[cfg(all(feature = "raft", not(feature = "test-hooks")))]
fn observe(routes: axum::Router, _start: &StartOptions) -> axum::Router {
    routes
}

/// How `talaan serve` was asked to start.
#[derive(Debug, Default, Clone)]
pub struct StartOptions {
    /// Observes the Raft requests this member receives (tests use it to see the headers on the wire).
    #[cfg(all(feature = "raft", feature = "test-hooks"))]
    pub raft_observer: Option<RaftObserver>,
    /// Start a new cluster from an existing single server's data file (member 1 only).
    pub seed_from: Option<std::path::PathBuf>,
    /// `seed_from` came from TALAAN_SEED_FROM: safe to leave set, so it only acts on the founder
    /// of a cluster with no Raft state yet, and is ignored (logged) everywhere else.
    pub seed_from_env: bool,
}

/// Open the store, bootstrap the tree and start serving. Listeners run on spawned tasks.
pub async fn start(cfg: &Config) -> Result<Running, String> {
    start_with(cfg, &StartOptions::default()).await
}

/// The PROXY protocol trust for every listener (`[proxy]`).
fn proxy_trust(cfg: &Config, listener: &str) -> Result<talaan_proxy::Trust, String> {
    if !cfg.proxy.listeners.iter().any(|l| l == listener) {
        return Ok(talaan_proxy::Trust::default());
    }
    Ok(talaan_proxy::Trust {
        proxies: cfg
            .proxy
            .trusted
            .iter()
            .map(|p| p.parse())
            .collect::<Result<_, String>>()?,
        timeout: humantime::parse_duration(&cfg.proxy.header_timeout)
            .map_err(|e| format!("proxy.header_timeout: {e}"))?,
    })
}

/// Entries a follower may lag its cluster-committed index and still be ready.
#[cfg(feature = "raft")]
const READY_LAG: u64 = 16;

/// Why a clustered member is not ready, or `Ok` once it can serve. The leader is ready once an entry of
/// its own term is applied (as `writable` requires); a follower once it is within `READY_LAG` of the
/// `cluster_committed` index the leader last reported (`RaftMetrics`).
#[cfg(feature = "raft")]
fn raft_ready(raft: &talaan_raft::TalaanRaft) -> Result<(), &'static str> {
    let m = raft.metrics();
    let m = m.borrow_watched();
    if m.current_leader.is_none() {
        return Err("no cluster leader known yet");
    }
    let applied = m.last_applied.as_ref();
    if m.current_leader == Some(m.id) {
        let own_term = applied.is_some_and(|a| a.committed_leader_id().term == m.current_term);
        return if own_term {
            Ok(())
        } else {
            Err("new leader is catching up")
        };
    }
    let Some(target) = m.cluster_committed.as_ref().map(|c| c.index) else {
        return Err("waiting for the leader's commit index");
    };
    if applied.map_or(0, |a| a.index) + READY_LAG >= target {
        Ok(())
    } else {
        Err("catching up to the leader's commit index")
    }
}

/// The directory's store as the Raft state machine's compactor (`Cluster::with_compactor`). A newtype
/// because both the trait and the store are foreign to this crate.
#[cfg(feature = "raft")]
struct StoreCompactor(Arc<RedbStore>);

#[cfg(feature = "raft")]
impl talaan_raft::Compactor for StoreCompactor {
    fn compact(&self, before: u64) -> std::io::Result<u64> {
        self.0
            .compact(before)
            .map_err(|e| std::io::Error::other(e.0))
    }

    fn compacted_scanned(&self) -> std::io::Result<u64> {
        self.0
            .compacted_scanned()
            .map_err(|e| std::io::Error::other(e.0))
    }
}

/// Like [`start`], with `talaan serve` options.
pub async fn start_with(cfg: &Config, start: &StartOptions) -> Result<Running, String> {
    // resolve() checks this too; a caller that skips it must not run a cluster with per-process keys.
    if cfg.cluster.is_some() && cfg.ldap.paging_key.is_none() {
        return Err("cluster mode needs [ldap] paging_key_file: a file of at least 32 random \
                    bytes, the same on every member, or paged LDAP searches cannot work across members"
            .into());
    }
    let redb = Arc::new(open_store(cfg)?);
    let store: Arc<dyn EntryStore> = redb.clone();
    #[cfg(feature = "metrics")]
    let metrics = cfg.active("metrics").then(|| {
        let m = Arc::new(talaan_metrics::Metrics::new());
        m.entries.set(store.count().unwrap_or(0) as i64);
        m.log_head.set(store.head().unwrap_or(0) as i64);
        m
    });
    #[cfg(feature = "raft")]
    let cluster = match &cfg.cluster {
        Some(c) => {
            // A v1 cluster starts from empty data; anything else is restored through the leader.
            if store.head().map_err(|e| e.0)? > 0 && !cfg.data_dir.join("raft.redb").exists() {
                return Err(format!(
                    "{} holds data but no raft.redb: a cluster member starts from an empty data \
                     directory (restore into the cluster through its leader)",
                    cfg.data_dir.display()
                ));
            }
            let id = c.id.expect("checked by Config::load");
            let mut cl = talaan_raft::Cluster::new(id)
                .with_release(env!("CARGO_PKG_VERSION"), RAFT_MIN_RELEASE);
            // 0.7.0 admits no certificate before a membership unless its ids are given: the founder probe needs these.
            cl = cl.admit_before_membership(c.members.keys().filter_map(|k| k.parse::<u64>().ok()));
            // Not wired while cluster compaction is off: the member then reports no compactor, so the
            // gate refuses every cut and no Compact entry is applied here.
            if crate::ops::CLUSTER_COMPACTION {
                cl = cl.with_compactor(Arc::new(StoreCompactor(redb.clone())));
            }
            if let Some(n) = c.snapshot_every {
                cl = cl.with_snapshot_every(n);
            }
            #[cfg(feature = "metrics")]
            if let Some(m) = &metrics {
                cl = cl.with_observer(Arc::new(RaftTimings(m.clone())));
            }
            Some((
                Arc::new(cl),
                id,
                c.secret.clone().expect("checked by Config::load"),
            ))
        }
        None => None,
    };
    // Webhooks in a cluster are sent by the leader only (see LeaderOnly).
    #[cfg(feature = "raft")]
    #[allow(unused_mut)]
    let mut leader_only: Option<Arc<LeaderOnly>> = None;
    // Mutated only when optional modules are compiled in.
    #[allow(unused_mut)]
    let mut sinks: Vec<Arc<dyn EventSink>> = vec![];
    #[allow(unused_mut)]
    let mut observer: Arc<dyn Observer> = Arc::new(NoObserver);

    #[cfg(feature = "metrics")]
    if let Some(m) = &metrics {
        sinks.push(m.clone());
        observer = m.clone();
    }

    // Gateway decisions are cached; the cache drops entries when their user or groups change.
    #[cfg(feature = "gateway")]
    let gw_cache = cfg.active("gateway").then(|| -> Result<_, String> {
        let ttl = humantime::parse_duration(&cfg.gateway.cache_ttl)
            .map_err(|e| format!("gateway.cache_ttl: {e}"))?;
        Ok(Arc::new(talaan_gateway::Cache::new(ttl)))
    });
    #[cfg(feature = "gateway")]
    let gw_cache = gw_cache.transpose()?;
    #[cfg(feature = "gateway")]
    if let Some(c) = &gw_cache {
        sinks.push(c.clone());
    }

    // Webhooks fire on the primary only, so a change is announced once.
    #[cfg(feature = "webhooks")]
    if cfg.active("webhooks") && !cfg.webhooks.is_empty() && !cfg.is_replica() {
        let targets = cfg
            .webhooks
            .iter()
            .map(|w| talaan_webhook::WebhookTarget {
                url: w.url.clone(),
                secret: w.secret.clone(),
            })
            .collect();
        // One source for the whole cluster, so (source, id) names a change, not a member.
        let source = match &cfg.cluster {
            Some(_) => format!("talaan://cluster/{}", cfg.suffix),
            None => format!(
                "talaan://{}",
                std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into())
            ),
        };
        let hooks = talaan_webhook::Webhooks::start(targets, source, observer.clone());
        #[cfg(feature = "raft")]
        let hooks: Arc<dyn EventSink> = match &cluster {
            Some(_) => {
                let l = Arc::new(LeaderOnly {
                    inner: hooks,
                    leading: Default::default(),
                });
                leader_only = Some(l.clone());
                l
            }
            None => hooks,
        };
        sinks.push(hooks);
    }

    // TLS: LDAPS and StartTLS share the certificate.
    #[cfg(feature = "ldaps")]
    let tls = match (&cfg.ldap.tls_cert, &cfg.ldap.tls_key) {
        (Some(cert), Some(key)) => Some(talaan_ldap::tls_acceptor(
            cert,
            key,
            cfg.ldap.client_ca.as_deref(),
        )?),
        _ => None,
    };
    #[cfg(not(feature = "ldaps"))]
    if cfg.ldap.ldaps_listen.is_some() || cfg.ldap.tls_cert.is_some() {
        return Err("TLS is configured but this build has no `ldaps` feature".into());
    }
    #[cfg(feature = "ldaps")]
    let has_tls = tls.is_some();
    #[cfg(not(feature = "ldaps"))]
    let has_tls = false;

    let mut extras = vec![];
    if has_tls {
        extras.push((
            "supportedExtension".to_string(),
            vec![talaan_core::STARTTLS_OID.to_string()],
        ));
        let mut mechs = vec!["PLAIN".to_string()];
        if cfg.ldap.client_ca.is_some() {
            mechs.push("EXTERNAL".to_string());
        }
        extras.push(("supportedSASLMechanisms".to_string(), mechs));
    }
    let acl: Vec<_> = cfg
        .acl
        .iter()
        .map(|r| r.to_rule())
        .collect::<Result<_, _>>()?;
    if !cfg.access.admin_only_account_state && cfg.rules_write_account_state() {
        tracing::warn!(
            "access: a rule lets non-admins lock, unlock or disable accounts (talaanLockedUntil, \
             pwdAccountLockedTime, SCIM active), because [access] admin_only_account_state is \
             off; on (the default) only the admin can. A delegated unlock right is planned (no release yet)"
        );
    }
    let sec = &cfg.security;
    let admin_dn = cfg.admin_dn.clone().unwrap_or_default();
    let admin_pw = cfg.admin_password.clone().unwrap_or_default();
    // Before the first password is hashed (Directory::new hashes the admin password).
    let cost = cfg.password.cost();
    if !talaan_core::domain::password::configure_argon2(cost)? {
        tracing::warn!("password: the Argon2 cost was already set; using that");
    }
    let lim = &cfg.limits;
    if !talaan_core::domain::password::configure_gate(talaan_core::domain::password::GateLimits {
        max_concurrent: lim.max_concurrent_hashes,
        wait: std::time::Duration::from_millis(lim.hash_wait_ms),
        ..Default::default()
    }) {
        tracing::warn!("limits: the password-check limits were already set; using those");
    }
    check_hash_memory(
        cost.m_kib,
        talaan_core::domain::password::gate_stats().max,
        cgroup_memory_limit(),
    )?;
    let mut dir = Directory::new(store, sinks, &cfg.suffix, &admin_dn, &admin_pw)
        .map_err(|e| e.to_string())?
        // The root DSE's vendorVersion: this server's version, not talaan-core's.
        .with_vendor_version(env!("CARGO_PKG_VERSION"))
        .with_api_token(cfg.api_token.clone())
        .with_observer(observer.clone())
        .with_warnings(warnings_to_log())
        .with_suffixes(&cfg.additional_suffixes)
        .map_err(|e| format!("additional_suffixes: {e}"))?
        .with_acl(acl, cfg.access.keep_default_rules)
        .with_enforce_must_change(cfg.password.enforce_must_change)
        .with_must_change_after_reset(cfg.password.must_change_after_reset)
        .with_password_policy(cfg.password.policy())
        .map_err(|e| format!("password: {e}"))?
        .with_admin_only_account_state(cfg.access.admin_only_account_state)
        .with_schema(cfg.schema.enforce)
        .with_nested_groups(cfg.schema.nested_groups)
        .with_bind_policy(BindPolicy {
            account_failures: sec.account_lockout_failures,
            account_lockout_ms: sec.account_lockout_seconds * 1000,
            ip_failures: sec.ip_lockout_failures,
            ip_lockout_ms: sec.ip_lockout_seconds * 1000,
            window_ms: sec.failure_window_seconds * 1000,
        })
        .with_rate_limit(cfg.limits.requests_per_second_per_ip, cfg.limits.burst)
        .with_search_limits(talaan_core::SearchLimits {
            max_entries: lim.max_search_entries,
            max_paged_entries: lim.max_paged_entries,
            time_limit_ms: lim.search_time_limit_ms,
            exempt: lim.exempt.clone(),
        })
        .with_root_dse(extras);
    #[cfg(feature = "replica")]
    let replica = cfg.is_replica().then(|| replica_config(cfg)).transpose()?;
    if cfg.is_replica() {
        dir = dir.read_only(cfg.replication.primary_ldap_url.clone().unwrap_or_default());
        // Failed logins are counted by the primary, so lockouts apply everywhere.
        #[cfg(feature = "replica")]
        if let Some(rc) = &replica {
            dir = dir.with_failure_reporter(Arc::new(talaan_replica::PrimaryReporter::new(rc)));
        }
    }
    // The CA members' Raft certificates must chain to (None: the public web roots).
    #[cfg(feature = "raft")]
    let raft_ca: Option<Vec<u8>> = match cfg.cluster.as_ref().and_then(|c| c.raft_ca_file.as_ref())
    {
        Some(f) => Some(
            std::fs::read(f).map_err(|e| format!("cluster.raft_ca_file {}: {e}", f.display()))?,
        ),
        None => None,
    };
    #[cfg(feature = "raft")]
    if let (Some((cl, _, secret)), Some(c)) = (&cluster, &cfg.cluster)
        && c.forward_writes
    {
        // A write that reaches a follower goes to the leader instead of a referral.
        dir = dir.with_forwarder(Arc::new(
            talaan_raft::forward::HttpForwarder::with_identity(
                (**cl).clone(),
                outbound_secret(c, secret),
                raft_ca.as_deref(),
                outbound_identity(cfg, c)?,
            )?,
        ));
    }
    #[cfg(feature = "raft")]
    if let Some((cl, _, _)) = &cluster {
        let c = cl.clone();
        dir = dir
            .with_consensus(cl.consensus())
            .with_failure_reporter(Arc::new(talaan_replica::PrimaryReporter::following(
                Arc::new(move || c.leader().map(|m| m.api_url)),
                talaan_replica::Auth::Token(cfg.api_token.clone().unwrap_or_default()),
            )));
    }
    let dir = Arc::new(dir);
    #[cfg(feature = "raft")]
    if let (Some((_, id, _)), Some(c)) = (&cluster, &cfg.cluster) {
        check_raft_security(cfg, c, *id)?;
    }
    // "New" = no vote and no log yet (talaan-raft), so even a crash between opening the store and
    // forming keeps the founder check. Must run before Cluster::start opens raft.redb.
    #[cfg(feature = "raft")]
    let raft_was_new = match &cluster {
        Some(_) => talaan_raft::Cluster::is_new(&cfg.data_dir)?,
        None => false,
    };
    // Only the founder (lowest id) forms the cluster; the others are brought in by it.
    #[cfg(feature = "raft")]
    let founder = match (&cluster, &cfg.cluster) {
        (Some((_, id, _)), Some(c)) => !c.join && cluster_members(c).keys().next() == Some(id),
        _ => false,
    };
    // The lost-founder check runs BEFORE Raft opens raft.redb: a refused start must leave no
    // raft.redb behind, or the restart would see "not new", skip the check and rejoin empty
    // under the old id.
    #[cfg(feature = "raft")]
    if let (Some((_, id, _)), Some(c)) = (&cluster, &cfg.cluster) {
        let members = cluster_members(c);
        if raft_was_new && founder {
            refuse_if_cluster_exists(
                &members,
                *id,
                c.secret.as_deref().unwrap_or_default(),
                raft_ca.as_deref(),
                outbound_identity(cfg, c)?,
                c.auth.as_str(),
                // Under the liveness probe's ~30 s: HTTP is not served while this waits.
                std::time::Duration::from_secs(20),
            )
            .await?;
        }
        // A pod mapped by ordinal_ids on an empty volume replaces a member of a running cluster.
        if raft_was_new && c.replacement {
            refuse_unless_cluster_exists(
                &members,
                *id,
                c.secret.as_deref().unwrap_or_default(),
                raft_ca.as_deref(),
                outbound_identity(cfg, c)?,
                c.auth.as_str(),
            )
            .await?;
        }
    }
    #[cfg(feature = "raft")]
    let raft = match &cluster {
        Some((cl, _, secret)) => Some(
            cl.start(
                dir.clone(),
                &cfg.data_dir,
                talaan_raft::http::HttpNetwork::with_identity(
                    cfg.cluster
                        .as_ref()
                        .map_or_else(|| secret.clone(), |c| outbound_secret(c, secret)),
                    raft_ca.as_deref(),
                    match &cfg.cluster {
                        Some(c) => outbound_identity(cfg, c)?,
                        None => None,
                    },
                )?,
            )
            .await?,
        ),
        None => None,
    };
    #[cfg(feature = "raft")]
    let seed_from = match &start.seed_from {
        Some(p) if start.seed_from_env && !(raft_was_new && founder) => {
            tracing::info!(
                path = %p.display(),
                "TALAAN_SEED_FROM ignored: only the founder of a cluster with no Raft state seeds it"
            );
            None
        }
        other => other.clone(),
    };
    #[cfg(feature = "raft")]
    if let Some(path) = &seed_from {
        let (Some((cl, id, _)), Some(c)) = (&cluster, &cfg.cluster) else {
            return Err("--seed-from needs a [cluster] section".into());
        };
        let me = c
            .members
            .get(&id.to_string())
            .ok_or("--seed-from: this member is not in cluster.members")?;
        let source = RedbStore::open(path)
            .map_err(|e| format!("--seed-from {}: {}", path.display(), e.0))?;
        let me = talaan_raft::Member {
            raft_url: me.raft_url.clone(),
            ldap_url: me.ldap_url.clone(),
            api_url: me.api_url.clone(),
            spki: None,
        };
        // Before any client listener opens: a client write now would take a change number.
        let n = talaan_raft::seed(cl, me, &source).await?;
        tracing::info!(replayed = n, from = %path.display(), "seeded the cluster from an existing server");
        // seed() forms a cluster of one; the other members join only when added.
        for (k, m) in c.members.iter().filter(|(k, _)| **k != id.to_string()) {
            tracing::warn!(
                "add member {k} now: talaan cluster add {k} --raft-url {} --ldap-url {} --api-url {}",
                m.raft_url,
                m.ldap_url,
                m.api_url
            );
        }
    }
    #[cfg(not(feature = "raft"))]
    if start.seed_from.is_some() {
        return Err("--seed-from needs a build with the `raft` feature".into());
    }
    #[cfg(feature = "raft")]
    let clustered = cluster.is_some();
    #[cfg(not(feature = "raft"))]
    let clustered = false;
    if clustered {
        // Formed and bootstrapped once the HTTP listener is up (below).
    } else if cfg.is_replica() {
        // A replica's log must be an exact copy of the primary's: it never writes its own.
        #[cfg(feature = "replica")]
        if let Some(rc) = replica {
            tracing::info!(primary = %rc.primary_url, "running as a read replica");
            tokio::spawn(talaan_replica::run(dir.clone(), rc, observer.clone()));
        }
        #[cfg(not(feature = "replica"))]
        return Err("this build has no `replica` feature".into());
    } else {
        let mut all = vec![cfg.suffix.clone()];
        all.extend(cfg.additional_suffixes.iter().cloned());
        dir.bootstrap(&all).map_err(|e| format!("bootstrap: {e}"))?;
    }

    // Cluster mode requires the key file (config.rs), so every member signs with the same key.
    let paging = Arc::new(match &cfg.ldap.paging_key {
        Some(key) => talaan_ldap::Paging::with_key(key.bytes()),
        None => {
            let p = talaan_ldap::Paging::default();
            let f = p.fingerprint();
            tracing::info!(
                key = %format!("{:02x}{:02x}{:02x}{:02x}", f[0], f[1], f[2], f[3]),
                "LDAP paged results: random key for this process; cookies end at restart \
                 (set ldap.paging_key_file to keep them)"
            );
            p
        }
    });
    let opts = talaan_ldap::Options {
        require_tls_for_bind: sec.require_tls_for_bind,
        max_connections: cfg.limits.max_connections,
        max_connections_per_ip: cfg.limits.max_connections_per_ip,
        #[cfg(feature = "ldaps")]
        starttls: tls.clone(),
        proxy: proxy_trust(cfg, "ldap")?,
        paging: paging.clone(),
    };
    let l = bind(&cfg.ldap.listen).await?;
    let ldap_addr = l.local_addr().map_err(|e| e.to_string())?;
    tokio::spawn(talaan_ldap::serve(
        l,
        dir.clone(),
        observer.clone(),
        opts.clone(),
    ));

    #[allow(unused_mut)]
    let mut ldaps_addr = None;
    #[cfg(feature = "ldaps")]
    if let Some(addr) = &cfg.ldap.ldaps_listen {
        let acceptor = tls
            .clone()
            .ok_or("ldaps_listen needs tls_cert and tls_key")?;
        let l = bind(addr).await?;
        ldaps_addr = Some(l.local_addr().map_err(|e| e.to_string())?);
        tokio::spawn(talaan_ldap::serve_tls(
            l,
            acceptor,
            dir.clone(),
            observer.clone(),
            opts,
        ));
    }

    #[cfg(feature = "http")]
    let http_addr = {
        use axum::{Router, extract::ConnectInfo, http::StatusCode, routing::get};
        let d = dir.clone();
        #[cfg(feature = "raft")]
        let ready_raft = raft.clone();
        #[allow(unused_mut)] // only the optional modules below add routes
        let mut app = Router::new().route("/livez", get(|| async { "ok" })).route(
            "/readyz",
            get(move || {
                let d = d.clone();
                #[cfg(feature = "raft")]
                let raft = ready_raft.clone();
                async move {
                    if let Err(e) = d.store().head() {
                        return (StatusCode::SERVICE_UNAVAILABLE, e.to_string());
                    }
                    #[cfg(feature = "raft")]
                    if let Some(Err(why)) = raft.as_ref().map(raft_ready) {
                        return (StatusCode::SERVICE_UNAVAILABLE, why.to_string());
                    }
                    (StatusCode::OK, "ready".to_string())
                }
            }),
        );
        #[cfg(feature = "metrics")]
        if let Some(m) = metrics {
            let paging = paging.clone();
            app = app.route(
                "/metrics",
                get(move || {
                    let (m, paging) = (m.clone(), paging.clone());
                    async move {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                            )],
                            with_paging_metrics(m.encode(), &paging),
                        )
                    }
                }),
            );
        }
        #[cfg(feature = "api")]
        if cfg.active("api") {
            app = app.merge(talaan_api::router(dir.clone()));
        }
        #[cfg(feature = "scim")]
        if cfg.active("scim") {
            app = app.merge(talaan_scim::router(dir.clone()));
        }
        #[cfg(feature = "gateway")]
        if let Some(c) = gw_cache {
            let trusted = cfg
                .gateway
                .trusted_proxies
                .iter()
                .map(|s| s.parse())
                .collect::<Result<_, String>>()?;
            // Fields a later talaan-gateway adds take its defaults.
            #[allow(clippy::needless_update)]
            let gw = talaan_gateway::GatewayConfig {
                trusted_proxies: trusted,
                change_password_url: cfg.gateway.change_password_url.clone(),
                allow_pending_password_change: cfg.gateway.allow_pending_password_change,
                group_dns_header: gateway_group_dns_header(cfg.gateway.group_dns_header),
                ..Default::default()
            };
            app = app.merge(talaan_gateway::router(dir.clone(), c, gw));
        }
        #[cfg(feature = "raft")]
        if let (Some(r), Some((cl, _, secret)), Some(c)) = (&raft, &cluster, &cfg.cluster) {
            // On the HTTP port unless Raft has its own (or while moving there). Never in certificate
            // mode: the config refuses the layouts that would put Raft on plain HTTP.
            if !c.auth.certs() && (c.raft_listen.is_none() || c.raft_on_http_port) {
                let routes = raft_routes(cfg, r, cl, secret, dir.clone(), c, raft_ca.as_deref())?;
                app = app.merge(observe(routes, start));
            }
        }
        #[cfg(feature = "web")]
        if cfg.active("web") {
            // Read, trimmed and checked (at least 16 bytes) by Config::resolve.
            let session_secret = match &cfg.web.session_secret {
                Some(k) => Some(k.bytes().to_vec()),
                None => {
                    tracing::warn!(
                        "web: no session_secret_file; sessions end when this server restarts"
                    );
                    None
                }
            };
            let secure_cookie = cfg.web.secure_cookie.unwrap_or(cfg.http.tls_cert.is_some());
            match (cfg.web.ui, &cfg.web.assets_dir) {
                (crate::config::WebUi::Tailwind, Some(assets)) => {
                    // The modern UI: its JSON API under /ui/api, its built files under /ui.
                    #[allow(unused_mut)]
                    let mut cluster = None;
                    #[cfg(feature = "raft")]
                    if let Some(r) = &raft {
                        let r = r.clone();
                        cluster = Some(talaan_web::ClusterStatus(Arc::new(move || {
                            serde_json::to_value(talaan_raft::status(&r)).ok()
                        })));
                    }
                    app = app
                        .merge(talaan_web::router(
                            dir.clone(),
                            talaan_web::WebConfig {
                                session_secret,
                                secure_cookie,
                                ui: talaan_web::UiMode::ApiOnly,
                                cluster,
                            },
                        ))
                        .merge(
                            talaan_web::spa_router(assets)
                                .map_err(|e| format!("web.assets_dir {}: {e}", assets.display()))?,
                        );
                }
                _ => {
                    app = app.merge(talaan_web::router(
                        dir.clone(),
                        talaan_web::WebConfig {
                            session_secret,
                            secure_cookie,
                            ..Default::default()
                        },
                    ));
                }
            }
        }
        #[cfg(feature = "mcp")]
        if cfg.active("mcp") {
            app = app.merge(talaan_mcp::router(
                dir.clone(),
                talaan_mcp::McpConfig {
                    allow_writes: cfg.mcp.allow_writes,
                },
            ));
        }
        let https_on = cfg.http.tls_cert.is_some();
        // HSTS on every response of this listener when it serves HTTPS (web UI, API, SCIM, MCP,
        // gateway, metrics, probes alike): browsers then never fall back to plain HTTP here.
        let app = hsts_layer(app, cfg.http.hsts());
        // Tell the handlers who is calling (for lockout and rate limits); never from a header.
        let app = app.layer(axum::middleware::from_fn(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                  mut req: axum::extract::Request,
                  next: axum::middleware::Next| async move {
                req.extensions_mut().insert(talaan_core::Client {
                    ip: Some(peer.ip()),
                    tls: https_on,
                });
                next.run(req).await
            },
        ));
        let h = bind(&cfg.http.listen).await?;
        let addr = h.local_addr().map_err(|e| e.to_string())?;
        // HTTPS reuses the LDAPS TLS code (rustls), so it needs the `ldaps` feature.
        #[cfg(feature = "ldaps")]
        let https = match (&cfg.http.tls_cert, &cfg.http.tls_key) {
            (Some(c), Some(k)) => Some(talaan_ldap::tls_acceptor(c, k, None)?),
            _ => None,
        };
        #[cfg(not(feature = "ldaps"))]
        if cfg.http.tls_cert.is_some() {
            return Err("http.tls_cert needs a build with the `ldaps` feature".into());
        }
        let trust = proxy_trust(cfg, "http")?;
        if !trust.proxies.is_empty() && cfg.cluster.is_some() {
            tracing::warn!(
                "proxy: the HTTP port also carries Raft and the probes, which send no PROXY header; \
                 make sure proxy.trusted does not cover the members or the kubelet"
            );
        }
        // TCP, then PROXY protocol from trusted balancers, then TLS: each layer only if set.
        let plain = !trust.proxies.is_empty();
        // TLS handshakes in progress, capped like LDAP connections (0 = unlimited).
        #[cfg(feature = "ldaps")]
        let handshakes = std::sync::Arc::new(tokio::sync::Semaphore::new(
            match cfg.limits.max_connections {
                0 => tokio::sync::Semaphore::MAX_PERMITS,
                n => n,
            },
        ));
        #[cfg(feature = "ldaps")]
        match (plain, https) {
            (false, None) => spawn_http(h, app),
            (true, None) => spawn_http(
                talaan_proxy::Listener::new(h, trust).map_err(|e| e.to_string())?,
                app,
            ),
            (false, Some(acc)) => spawn_http(TlsListener::new(h, acc, handshakes), app),
            (true, Some(acc)) => spawn_http(
                TlsListener::new(
                    talaan_proxy::Listener::new(h, trust).map_err(|e| e.to_string())?,
                    acc,
                    handshakes,
                ),
                app,
            ),
        }
        #[cfg(not(feature = "ldaps"))]
        if plain {
            spawn_http(
                talaan_proxy::Listener::new(h, trust).map_err(|e| e.to_string())?,
                app,
            );
        } else {
            spawn_http(h, app);
        }
        Some(addr)
    };
    #[cfg(not(feature = "http"))]
    let http_addr = None;

    // Raft on its own listener, for the members only: TLS (unless insecure_raft), no PROXY
    // protocol, no rate limits. Detached like the HTTP and LDAP listeners: it lives as long as
    // the process (tests use a free port per server).
    #[cfg(feature = "raft")]
    let raft_addr = match (&raft, &cluster, &cfg.cluster) {
        (Some(r), Some((cl, _, secret)), Some(c)) if c.raft_listen.is_some() => {
            let l = c.raft_listen.as_deref().unwrap_or_default();
            let listener = bind(l).await?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            let app = raft_routes(cfg, r, cl, secret, dir.clone(), c, raft_ca.as_deref())?;
            let app = observe(app, start);
            if c.auth.certs() {
                // Certificate mode: TLS that requires a member certificate. The config guarantees
                // the certificate, the key and the CA are set and that Raft is not on plain HTTP.
                let (cert, key) =
                    raft_cert(cfg, c).ok_or("certificate mode needs a Raft certificate")?;
                let ca = c
                    .raft_ca_file
                    .as_deref()
                    .ok_or("certificate mode needs cluster.raft_ca_file")?;
                let cluster_id = c.cluster_id.clone().unwrap_or_default();
                let acc = raft_certs::acceptor(cert, key, ca, &c.member_intermediates)?;
                let l = raft_certs::RaftListener::new(listener, acc, cluster_id, 64)
                    .map_err(|e| e.to_string())?;
                raft_certs::serve(app, l);
            } else {
                match raft_cert(cfg, c) {
                    #[cfg(feature = "ldaps")]
                    Some((cert, key)) => {
                        let acc = talaan_ldap::tls_acceptor(cert, key, None)?;
                        // Members only: a small cap on handshakes in flight.
                        let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
                        spawn_http(TlsListener::new(listener, acc, limit), app);
                    }
                    #[cfg(not(feature = "ldaps"))]
                    Some(_) => {
                        return Err("Raft over TLS needs a build with the `ldaps` feature".into());
                    }
                    None => spawn_http(listener, app),
                }
            }
            tracing::info!(
                raft_addr = %addr,
                tls = !c.insecure_raft,
                on_http_port_too = c.raft_on_http_port,
                "raft listening"
            );
            Some(addr)
        }
        _ => None,
    };
    #[cfg(not(feature = "raft"))]
    let raft_addr = None;

    #[cfg(feature = "raft")]
    let cluster_handle = cluster.as_ref().map(|(cl, _, _)| cl.clone());
    #[cfg(feature = "raft")]
    if let (Some((cl, id, _)), Some(raft), Some(c)) = (cluster, raft, &cfg.cluster) {
        let members = cluster_members(c);
        let mut all = vec![cfg.suffix.clone()];
        all.extend(cfg.additional_suffixes.iter().cloned());
        // A member that lost its data never forms a second cluster (see `founder` above).
        let release = release_client(cfg, c, raft_ca.as_deref())?;
        raft_certs::spawn_release_poll(raft.clone(), cl.access(), release);
        tokio::spawn(run_cluster(
            cl,
            raft,
            id,
            founder.then_some(members),
            dir.clone(),
            all,
            leader_only,
        ));
    }

    let modules: Vec<&str> = crate::config::MODULES
        .iter()
        .map(|(n, _)| *n)
        .filter(|n| cfg.active(n))
        .collect();
    tracing::info!(%ldap_addr, ?ldaps_addr, ?http_addr, suffix = %cfg.suffix, role = %cfg.replication.role, ?modules, "talaan started");
    Ok(Running {
        ldap_addr,
        ldaps_addr,
        http_addr,
        raft_addr,
        directory: dir,
        paging,
        #[cfg(feature = "raft")]
        cluster: cluster_handle,
    })
}

/// The Raft routes of this member: the library's, with the certificate-mode fields on `/raft/status`.
/// Secret-checked on every route; a request with a certificate identity is also checked for revocation.
#[cfg(feature = "raft")]
fn raft_routes(
    cfg: &Config,
    r: &talaan_raft::TalaanRaft,
    cl: &Arc<talaan_raft::Cluster>,
    secret: &str,
    dir: Arc<talaan_core::Directory>,
    c: &crate::config::ClusterConfig,
    raft_ca: Option<&[u8]>,
) -> Result<axum::Router, String> {
    let auth = library_auth(c);
    let release = release_client(cfg, c, raft_ca)?;
    let routes = talaan_raft::http::router_with_auth(
        r.clone(),
        secret.to_string(),
        c.max_message_bytes(),
        cl.access(),
        auth,
        release,
    )
    .merge(talaan_raft::forward::router_with_auth(
        dir,
        secret.to_string(),
        talaan_raft::forward::FORWARD_BODY_LIMIT,
        cl.access(),
        auth,
    ))
    .merge(compact_router(cl.clone(), secret.to_string()));
    let fields = raft_certs::StatusFields {
        mode: c.auth.as_str(),
        accepted_member_spki: c.member_intermediates.clone(),
        cert_issuer_spki: raft_cert(cfg, c).and_then(|(cert, _)| raft_certs::cert_issuer_pin(cert)),
    };
    Ok(raft_certs::status_layer(routes, fields))
}

/// `POST /raft/compact`: one compaction window (`Cluster::compact`), admin only. The cluster secret is
/// the only credential, as for the membership routes; the certificate listener refuses it in
/// `membership_guard`. Body: `{"before": <sequence number or RFC 3339 time>}`. While cluster compaction
/// is off (`ops::CLUSTER_COMPACTION`) the handler is a permanent refusal, checked after the secret.
#[cfg(feature = "raft")]
fn compact_router(cl: Arc<talaan_raft::Cluster>, secret: String) -> axum::Router {
    let route = if crate::ops::CLUSTER_COMPACTION {
        axum::routing::post(compact_route)
    } else {
        axum::routing::post(compact_refused)
    };
    axum::Router::new()
        .route("/raft/compact", route)
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::new(secret),
            require_secret,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(1024))
        .with_state(cl)
}

/// Refuses a request without the cluster secret as its bearer, before the body is read (constant time).
#[cfg(feature = "raft")]
async fn require_secret(
    axum::extract::State(secret): axum::extract::State<Arc<String>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let given = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let ok = given.is_some_and(|g| {
        let (g, s) = (g.as_bytes(), secret.as_bytes());
        g.len() == s.len() && g.iter().zip(s).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    });
    if ok {
        next.run(req).await
    } else {
        axum::http::StatusCode::UNAUTHORIZED.into_response()
    }
}

#[cfg(feature = "raft")]
#[derive(serde::Deserialize)]
struct CompactBody {
    before: Before,
}

/// `before` as a sequence number, or a time string in the formats `talaan compact` takes.
#[cfg(feature = "raft")]
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Before {
    Seq(u64),
    Text(String),
}

/// The cut a request names: a sequence number, or a time (resolved on the leader).
#[cfg(feature = "raft")]
enum Target {
    Seq(u64),
    Time(u64),
}

/// The cut as a sequence number, clamped to head + 1 once, after the leadership check and a
/// linearizable read, so the cut a reply names is the one every later window runs toward. A time is
/// `seq_at_time + 1`, the same as `talaan compact` on a single server. `Err` is the response to send.
#[cfg(feature = "raft")]
// The error is the response we send anyway.
#[allow(clippy::result_large_err)]
async fn resolve_before(
    cl: &talaan_raft::Cluster,
    before: Before,
) -> Result<u64, axum::response::Response> {
    use axum::response::IntoResponse;
    let bad = |m: &str| (axum::http::StatusCode::BAD_REQUEST, m.to_string()).into_response();
    let target = match before {
        Before::Seq(s) => Target::Seq(s),
        Before::Text(t) => match talaan_core::AsOf::parse(t.trim()) {
            Some(talaan_core::AsOf::Seq(s)) => Target::Seq(s),
            Some(talaan_core::AsOf::TimeMs(ms)) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as u64);
                if ms > now {
                    return Err(bad("before must be a time in the past"));
                }
                Target::Time(ms)
            }
            None => return Err(bad("before must be a sequence number or RFC 3339 time")),
        },
    };
    let not_leader = || {
        (
            axum::http::StatusCode::CONFLICT,
            axum::Json(talaan_raft::MemberError::NotLeader(cl.leader())),
        )
            .into_response()
    };
    let Some(raft) = cl.raft() else {
        return Err(bad("cluster not started"));
    };
    if talaan_raft::status(raft).leader != Some(cl.id()) {
        return Err(not_leader());
    }
    if raft
        .ensure_linearizable(openraft::raft::ReadPolicy::ReadIndex)
        .await
        .is_err()
    {
        return Err(not_leader());
    }
    let Some(dir) = cl.directory() else {
        return Err(bad("cluster not started"));
    };
    let store_error = |detail: &str| {
        tracing::warn!(error = %detail, "compaction: the store failed");
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(talaan_raft::MemberError::Refused(
                "the store is unavailable: see the server log".into(),
            )),
        )
            .into_response()
    };
    let head = dir.store().head().map_err(|e| store_error(&e.0))?;
    let cut = match target {
        Target::Seq(s) => s,
        Target::Time(ms) => dir.store().seq_at_time(ms).map_err(|e| store_error(&e.0))? + 1,
    };
    Ok(cut.min(head + 1))
}

/// `{"scanned", "done", "before"}`: one window, and the cut it was run toward as a sequence number.
/// The CLI sends that sequence on later calls, so the cut does not drift.
#[cfg(feature = "raft")]
#[derive(serde::Serialize)]
struct CompactReply {
    #[serde(flatten)]
    step: talaan_raft::CompactStep,
    before: u64,
}

/// Whether a refusal from `Cluster::compact` needs an operator (the version gate, a member without a
/// compactor). Matches talaan-raft 0.7.1's texts (src/lib.rs); the library is pinned.
#[cfg(feature = "raft")]
fn refusal_is_permanent(msg: &str) -> bool {
    msg.starts_with("the version gate does not pass")
        || msg.starts_with("this member has no compactor")
}

/// A refusal as a response. Permanent: 422, not retried. Transient (a membership change in flight, no
/// majority in time, no linearizable read): 503, retry with the same cut. Anything else is a store or
/// I/O failure: 503 with a fixed message, the detail only in the server log.
#[cfg(feature = "raft")]
fn refusal_response(msg: String) -> axum::response::Response {
    use axum::response::IntoResponse;
    // The library's text for each transient kind, and the fixed body sent in its place.
    const TRANSIENT: [(&str, &str); 4] = [
        (
            "a membership change is not committed",
            "a membership change is in progress: retry the same cut",
        ),
        (
            "no majority confirmed",
            "no majority confirmed the window in time: retry the same cut",
        ),
        (
            "no linearizable read",
            "the member could not confirm its leadership: retry the same cut",
        ),
        (
            "the leader has not applied its commit index in time",
            "the leader is still applying its log: retry the same cut",
        ),
    ];
    if refusal_is_permanent(&msg) {
        return (
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            axum::Json(talaan_raft::MemberError::Refused(msg)),
        )
            .into_response();
    }
    if let Some((_, fixed)) = TRANSIENT.iter().find(|(k, _)| msg.starts_with(k)) {
        tracing::info!(detail = %msg, "compaction window deferred");
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(talaan_raft::MemberError::Refused((*fixed).into())),
        )
            .into_response();
    }
    tracing::warn!(detail = %msg, "compaction refused");
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(talaan_raft::MemberError::Refused(
            "compaction is unavailable: see the server log".into(),
        )),
    )
        .into_response()
}

/// `POST /raft/compact` while cluster compaction is off: 403, permanent. Not 422 or 503, which the CLI's
/// window client retries; 403 is what the certificate listener answers for the same route.
#[cfg(feature = "raft")]
async fn compact_refused() -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::FORBIDDEN,
        axum::Json(talaan_raft::MemberError::Refused(
            crate::ops::CLUSTER_COMPACTION_REFUSED.into(),
        )),
    )
        .into_response()
}

/// One window of `POST /raft/compact`. Not the leader: 409 with the leader, as the membership routes.
/// A refusal is 422 (permanent) or 503 (transient, retry with the same cut); a bad time is 400.
#[cfg(feature = "raft")]
async fn compact_route(
    axum::extract::State(cl): axum::extract::State<Arc<talaan_raft::Cluster>>,
    axum::Json(b): axum::Json<CompactBody>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let cut = match resolve_before(&cl, b.before).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match cl.compact(cut).await {
        Ok(step) => axum::Json(CompactReply { step, before: cut }).into_response(),
        Err(e @ talaan_raft::MemberError::NotLeader(_)) => {
            (axum::http::StatusCode::CONFLICT, axum::Json(e)).into_response()
        }
        Err(talaan_raft::MemberError::Refused(msg)) => refusal_response(msg),
    }
}

#[cfg(all(test, feature = "raft"))]
mod compact_refusal_tests {
    use super::{refusal_is_permanent, refusal_response};

    async fn body_of(r: axum::response::Response) -> (axum::http::StatusCode, String) {
        let s = r.status();
        let b = axum::body::to_bytes(r.into_body(), 4096).await.unwrap();
        (s, String::from_utf8_lossy(&b).into_owned())
    }

    #[tokio::test]
    async fn permanent_refusals_are_422_and_transient_ones_503() {
        let gate = "the version gate does not pass: a member's release is unknown";
        assert!(refusal_is_permanent(gate));
        let (s, _) = body_of(refusal_response(gate.into())).await;
        assert_eq!(s, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        let (s, _) = body_of(refusal_response(
            "a membership change is not committed yet; the window waits".into(),
        ))
        .await;
        assert_eq!(s, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn transient_bodies_are_fixed_text() {
        let (s, body) = body_of(refusal_response(
            "no majority confirmed the compaction window in time; retry with the same cut; node 7 at 10.1.2.3".into(),
        ))
        .await;
        assert_eq!(s, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("retry the same cut"), "{body}");
        assert!(
            !body.contains("10.1.2.3") && !body.contains("node 7"),
            "{body}"
        );
    }

    /// The refusal texts talaan-raft 0.7.1 produces for `Cluster::compact` (src/lib.rs, the lines noted).
    /// A library bump that changes a text fails here: update the literal and its mapping together.
    #[tokio::test]
    async fn talaan_raft_071_refusals_map_to_their_status() {
        use axum::http::StatusCode;
        let cases: [(&str, StatusCode); 6] = [
            // lib.rs:376 (no compactor), 417-418 (version gate), both permanent.
            (
                "this member has no compactor (Cluster::with_compactor)",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                "the version gate does not pass: a member's release is unknown or older than compaction needs, or a member has no compactor",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            // lib.rs:393-394: a membership change is in flight.
            (
                "a membership change is not committed yet; the compaction window waits for it",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            // lib.rs:428-429: the write did not reach a majority in time.
            (
                "no majority confirmed the compaction window in time; retry with the same cut",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            // lib.rs:728: the read barrier failed without a leader to forward to.
            (
                "no linearizable read: the leader could not be reached",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            // lib.rs:730-731: the 10 s read-barrier bound expired.
            (
                "the leader has not applied its commit index in time; retry",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ];
        for (msg, want) in cases {
            let (s, body) = body_of(refusal_response(msg.into())).await;
            assert_eq!(s, want, "{msg}");
            // A transient refusal never echoes the library text (it may carry node addresses).
            if want == StatusCode::SERVICE_UNAVAILABLE {
                assert!(body.contains("retry the same cut"), "{msg}: {body}");
            }
        }
    }

    #[tokio::test]
    async fn store_detail_stays_in_the_log_not_the_body() {
        let (s, body) = body_of(refusal_response(
            "io error: disk on fire /var/lib/talaan".into(),
        ))
        .await;
        assert_eq!(s, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !body.contains("disk on fire") && !body.contains("/var/lib"),
            "{body}"
        );
    }
}

/// The library's admission for the Raft routes: the secret, a member certificate, or either.
#[cfg(feature = "raft")]
fn library_auth(c: &crate::config::ClusterConfig) -> talaan_raft::http::Auth {
    use crate::config::ClusterAuth;
    match c.auth {
        ClusterAuth::Secret => talaan_raft::http::Auth::Secret,
        ClusterAuth::Both => talaan_raft::http::Auth::Either,
        ClusterAuth::Certs => talaan_raft::http::Auth::Certificate,
    }
}

/// The cluster secret as outbound Raft traffic may send it: none in `certs` mode, where the member
/// certificate is the only credential.
#[cfg(feature = "raft")]
fn outbound_secret(c: &crate::config::ClusterConfig, secret: &str) -> String {
    if matches!(c.auth, crate::config::ClusterAuth::Certs) {
        String::new()
    } else {
        secret.to_string()
    }
}

/// `req` with the cluster secret as its bearer, except in `certs` mode, where it sends none.
#[cfg(feature = "raft")]
fn with_bearer(req: reqwest::RequestBuilder, mode: &str, secret: &str) -> reqwest::RequestBuilder {
    if mode == "certs" {
        req
    } else {
        req.bearer_auth(secret)
    }
}

/// This member's client identity for outbound Raft traffic: its certificate, in the certificate modes.
#[cfg(feature = "raft")]
fn outbound_identity(
    cfg: &Config,
    c: &crate::config::ClusterConfig,
) -> Result<Option<reqwest::Identity>, String> {
    if !c.auth.certs() {
        return Ok(None);
    }
    raft_cert(cfg, c)
        .map(|(cert, key)| raft_certs::identity(cert, key))
        .transpose()
}

/// The client for release reads. It trusts `cluster.raft_ca_file` whenever one is set, in every mode, as
/// Raft traffic does; with none, the system roots. The member certificate is presented in the
/// certificate modes only.
#[cfg(feature = "raft")]
fn release_client(
    cfg: &Config,
    c: &crate::config::ClusterConfig,
    raft_ca: Option<&[u8]>,
) -> Result<reqwest::Client, String> {
    raft_certs::release_client(raft_ca, outbound_identity(cfg, c)?)
}

/// The certificate `raft_listen` serves: its own, else the HTTPS one; None with insecure_raft.
#[cfg(feature = "raft")]
fn raft_cert<'a>(
    cfg: &'a Config,
    c: &'a crate::config::ClusterConfig,
) -> Option<(&'a std::path::Path, &'a std::path::Path)> {
    if c.insecure_raft {
        return None;
    }
    match (&c.raft_tls_cert, &c.raft_tls_key) {
        (Some(cert), Some(key)) => Some((cert, key)),
        _ => cfg
            .http
            .tls_cert
            .as_deref()
            .zip(cfg.http.tls_key.as_deref()),
    }
}

/// Warn about plain Raft, and refuse a certificate that doesn't name this member's own Raft
/// host: peers would fail every handshake, which looks like a network problem, not a cert one.
#[cfg(feature = "raft")]
fn check_raft_security(
    cfg: &Config,
    c: &crate::config::ClusterConfig,
    id: u64,
) -> Result<(), String> {
    if c.raft_listen.is_some() && c.insecure_raft {
        tracing::warn!(
            "cluster.insecure_raft: Raft (directory data, password hashes, the cluster secret) \
             crosses the network in plain text. For local tests only"
        );
    }
    if c.raft_listen.is_some() && c.raft_on_http_port {
        tracing::warn!(
            "cluster.raft_on_http_port: the HTTP port also serves Raft (plain HTTP unless the HTTP \
             port is HTTPS) while the cluster moves to raft_listen; turn it off once every member \
             is moved (`talaan cluster status`)"
        );
    }
    let Some(me) = c.members.get(&id.to_string()) else {
        // A member added later (join): its address is in the cluster, not here, so the name
        // can't be checked, but the certificate itself can.
        #[cfg(feature = "ldaps")]
        if let Some((cert, _)) = raft_cert(cfg, c) {
            check_raft_cert(cert, c.raft_ca_file.as_deref())?;
        }
        return Ok(());
    };
    let (https, port) = crate::config::url_scheme_port(&me.raft_url);
    if !https {
        // The flag acknowledges the 0.4 layout (0.6.0 requires it): one plain line instead of the
        // warning, so the start-up log still says Raft is unencrypted.
        if c.raft_listen.is_none() && c.legacy_raft_on_http_port {
            tracing::info!(
                raft_url = %me.raft_url,
                "Raft on the plain-HTTP port (cluster.legacy_raft_on_http_port): unencrypted, \
                 including password hashes and the cluster secret"
            );
        }
        if c.raft_listen.is_none() && !c.legacy_raft_on_http_port {
            return Err(format!(
                "Raft between members would be plain HTTP on the HTTP port ({}): directory data, \
                 password hashes, forwarded passwords and the cluster secret unencrypted. Move it \
                 to cluster.raft_listen with TLS, or set http.tls_cert; to keep the 0.4 layout \
                 knowingly, set cluster.legacy_raft_on_http_port = true",
                me.raft_url
            ));
        }
        return Ok(());
    }
    let raft_port = c
        .raft_listen
        .as_deref()
        .and_then(|l| l.parse::<SocketAddr>().ok())
        .map(|a| a.port());
    let cert = if port.is_some() && port == raft_port {
        raft_cert(cfg, c).map(|(cert, _)| cert)
    } else {
        cfg.http.tls_cert.as_deref()
    };
    let Some(cert) = cert else {
        return Ok(());
    };
    #[cfg(feature = "ldaps")]
    {
        let host = host_of(&me.raft_url);
        if !cert_names(cert, host)? {
            return Err(format!(
                "cluster: the certificate {} does not name this member's Raft host {host} \
                 (cluster.members.{id}.raft_url = {}), so every peer would fail the TLS handshake. \
                 Add it to the certificate's DNS names, e.g. cert-manager \
                 `dnsNames: [\"*.<release>-headless.<namespace>.svc\"]`",
                cert.display(),
                me.raft_url
            ));
        }
        // What peers check in the handshake when they trust cluster.raft_ca_file (with no
        // raft_ca_file they use the platform's roots, which this doesn't check).
        check_raft_cert(cert, c.raft_ca_file.as_deref())?;
    }
    let _ = cert;
    Ok(())
}

/// Adds the LDAP paged-history counter to the metrics text. `talaan-metrics` does not own it, so
/// it is appended before the OpenMetrics `# EOF` marker.
#[cfg(feature = "metrics")]
fn with_paging_metrics(mut body: String, paging: &talaan_ldap::Paging) -> String {
    let line = format!(
        "# HELP talaan_ldap_paged_history_pages Paged LDAP search pages read from history instead of the live index.\n\
         # TYPE talaan_ldap_paged_history_pages counter\n\
         talaan_ldap_paged_history_pages_total {}\n",
        paging.fallbacks()
    );
    match body.rfind("# EOF") {
        Some(i) => body.insert_str(i, &line),
        None => body.push_str(&line),
    }
    body
}

/// The host of an http(s) URL, without brackets around an IPv6 address.
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn host_of(u: &str) -> &str {
    let rest = u.split_once("://").map_or(u, |(_, r)| r);
    let hostport = rest.split(['/', '?']).next().unwrap_or_default();
    if let Some(v6) = hostport.strip_prefix('[') {
        return v6.split(']').next().unwrap_or_default();
    }
    hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
}

/// The first certificate in a PEM file.
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn first_cert(cert: &std::path::Path) -> Result<rustls_pki_types::CertificateDer<'static>, String> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .next()
        .ok_or_else(|| format!("{}: no certificate in it", cert.display()))?
        .map_err(|e| format!("{}: {e}", cert.display()))
}

/// Whether the first certificate in a PEM file is a CA certificate (basicConstraints cA).
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn cert_is_ca(cert: &std::path::Path) -> Result<bool, String> {
    Ok(basic_constraints_ca(first_cert(cert)?.as_ref()))
}

/// Whether a DER certificate's basicConstraints (2.5.29.19) says cA = TRUE. Reads only that
/// extension: its OID, an optional critical flag, then OCTET STRING { SEQUENCE { BOOLEAN } }.
/// Absent, malformed or cA FALSE: false.
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn basic_constraints_ca(der: &[u8]) -> bool {
    /// A DER length and what follows it (short form, or long form up to 2 bytes).
    fn len(b: &[u8]) -> Option<(usize, &[u8])> {
        match *b.first()? {
            n @ 0..=0x7f => Some((n as usize, &b[1..])),
            0x81 => Some((*b.get(1)? as usize, b.get(2..)?)),
            0x82 => Some((
                (*b.get(1)? as usize) << 8 | *b.get(2)? as usize,
                b.get(3..)?,
            )),
            _ => None,
        }
    }
    const OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x13];
    let Some(at) = der.windows(OID.len()).position(|w| w == OID) else {
        return false;
    };
    let mut p = &der[at + OID.len()..];
    if p.starts_with(&[0x01, 0x01]) {
        p = p.get(3..).unwrap_or_default(); // critical
    }
    let Some(inner) = p
        .strip_prefix(&[0x04])
        .and_then(len)
        .and_then(|(n, rest)| rest.get(..n))
    else {
        return false;
    };
    let Some(seq) = inner
        .strip_prefix(&[0x30])
        .and_then(len)
        .map(|(_, rest)| rest)
    else {
        return false;
    };
    seq.starts_with(&[0x01, 0x01]) && seq.get(2).is_some_and(|b| *b != 0)
}

/// Why a Raft certificate doesn't verify, and whether that must stop the start.
#[cfg(all(feature = "raft", feature = "ldaps"))]
#[derive(Debug)]
struct CertProblem {
    stop: bool,
    msg: String,
}

/// The checks on this member's Raft certificate that don't need its address: refuse a CA
/// certificate (its private key would be on every member) and one without serverAuth; log, but
/// start, when it doesn't verify against `cluster.raft_ca_file` for a reason that can pass (time,
/// a CA bundle mid-rotation), so LDAP and HTTP still serve.
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn check_raft_cert(cert: &std::path::Path, ca: Option<&std::path::Path>) -> Result<(), String> {
    if cert_is_ca(cert)? {
        return Err(format!(
            "cluster: the Raft certificate {} is a CA certificate (basicConstraints CA:TRUE): \
             the other members refuse it, so Raft can't connect, and every member would hold the \
             CA's private key. Use a member certificate issued by that CA",
            cert.display()
        ));
    }
    if let Some(ca) = ca
        && let Err(p) = raft_cert_verifies(cert, ca, rustls_pki_types::UnixTime::now())
    {
        if p.stop {
            return Err(p.msg);
        }
        tracing::error!(
            "{}; starting anyway, but Raft won't connect until it does",
            p.msg
        );
    }
    Ok(())
}

/// Whether the certificate chain in `cert` (the member certificate, then any intermediates)
/// verifies against the certificates in `ca` at `now` for server authentication, as each
/// peer's handshake checks it. Err says why not.
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn raft_cert_verifies(
    cert: &std::path::Path,
    ca: &std::path::Path,
    now: rustls_pki_types::UnixTime,
) -> Result<(), CertProblem> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let stop = |msg: String| CertProblem { stop: true, msg };
    let pems = |f: &std::path::Path| -> Result<Vec<CertificateDer<'static>>, String> {
        CertificateDer::pem_file_iter(f)
            .and_then(|i| i.collect())
            .map_err(|e| format!("{}: {e}", f.display()))
    };
    let chain = pems(cert).map_err(stop)?;
    let cas = pems(ca).map_err(stop)?;
    let anchors = cas
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| stop(format!("cluster.raft_ca_file {}: {e}", ca.display())))?;
    let ee = chain
        .first()
        .ok_or_else(|| stop(format!("{}: no certificate in it", cert.display())))?;
    let ee = webpki::EndEntityCert::try_from(ee)
        .map_err(|e| stop(format!("{}: {e}", cert.display())))?;
    let verify = |at| {
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &chain[1..],
            at,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map(|_| ())
    };
    let Err(mut e) = verify(now) else {
        return Ok(());
    };
    // webpki reports a time error before it reads the extendedKeyUsage, so an expired (or not
    // yet valid) certificate without serverAuth would be logged, not refused: look again at the
    // reported validity bound (a few times, for issuers out of their own validity too).
    let mut probe = e.clone();
    for _ in 0..4 {
        let at = match probe {
            webpki::Error::CertExpired { not_after, .. } => not_after,
            webpki::Error::CertNotValidYet { not_before, .. } => not_before,
            _ => break,
        };
        match verify(at) {
            #[allow(deprecated)]
            Err(
                eku @ (webpki::Error::RequiredEkuNotFound
                | webpki::Error::RequiredEkuNotFoundContext(_)),
            ) => {
                e = eku;
                break;
            }
            Err(other) => probe = other,
            Ok(()) => break,
        }
    }
    // A certificate without serverAuth is wrong whatever the time or the peers' bundles: stop.
    // The rest can be passing (a clock behind, a CA bundle mid-rotation): say so and start.
    let (stop, why) = match e {
        webpki::Error::UnknownIssuer => (
            false,
            "it isn't issued by a CA in that file (or an intermediate is missing after it in the \
             certificate file)"
                .into(),
        ),
        webpki::Error::CertExpired { .. } => (false, "it has expired".into()),
        webpki::Error::CertNotValidYet { .. } => (false, "it isn't valid yet".into()),
        #[allow(deprecated)]
        webpki::Error::RequiredEkuNotFound | webpki::Error::RequiredEkuNotFoundContext(_) => (
            true,
            "its extendedKeyUsage (or an intermediate's in its chain) doesn't include serverAuth"
                .into(),
        ),
        e => (false, format!("{e}")),
    };
    Err(CertProblem {
        stop,
        msg: format!(
            "cluster: the Raft certificate {} doesn't verify against cluster.raft_ca_file {}: \
             {why}, so peers that trust only that file fail the TLS handshake",
            cert.display(),
            ca.display()
        ),
    })
}

/// Whether the first certificate in a PEM file is valid for `host` (DNS name or IP).
#[cfg(all(feature = "raft", feature = "ldaps"))]
fn cert_names(cert: &std::path::Path, host: &str) -> Result<bool, String> {
    use rustls_pki_types::ServerName;
    let der = first_cert(cert)?;
    let ee =
        webpki::EndEntityCert::try_from(&der).map_err(|e| format!("{}: {e}", cert.display()))?;
    let name = ServerName::try_from(host).map_err(|e| format!("raft_url host {host:?}: {e}"))?;
    Ok(ee.verify_is_valid_for_subject_name(&name).is_ok())
}

#[cfg(feature = "replica")]
fn replica_config(cfg: &Config) -> Result<talaan_replica::Config, String> {
    let r = &cfg.replication;
    Ok(talaan_replica::Config {
        primary_url: r
            .primary_url
            .clone()
            .ok_or("replication.primary_url is required")?,
        auth: talaan_replica::Auth::Token(r.token.clone().ok_or("replication.token is required")?),
        poll_interval: std::time::Duration::from_millis(r.poll_interval_ms.max(50)),
        batch: 1000,
        long_poll: std::time::Duration::from_secs(r.long_poll_seconds.min(30)),
    })
}

/// Webhooks for a cluster: every member applies every change, but only the leader sends it.
#[cfg(feature = "raft")]
struct LeaderOnly {
    inner: Arc<dyn EventSink>,
    leading: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "raft")]
impl EventSink for LeaderOnly {
    fn publish(&self, ev: &talaan_core::DirectoryEvent) {
        if self.leading.load(std::sync::atomic::Ordering::SeqCst) {
            self.inner.publish(ev);
        }
    }
}

/// Events a new leader sends again: the old one may have died before sending them.
#[cfg(feature = "raft")]
const WEBHOOK_REPLAY: u64 = 1000;

/// Form the cluster, bootstrap the tree through whichever member leads, and keep webhooks
/// following the leadership.
#[cfg(feature = "raft")]
async fn run_cluster(
    cl: Arc<talaan_raft::Cluster>,
    raft: talaan_raft::TalaanRaft,
    id: u64,
    // None: a joining member, which waits for `talaan cluster add` instead of forming.
    members: Option<std::collections::BTreeMap<u64, talaan_raft::Member>>,
    dir: Arc<Directory>,
    suffixes: Vec<String>,
    hooks: Option<Arc<LeaderOnly>>,
) {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    // The founder forms with the same list at every start; once the cluster exists it is a
    // no-op. Every other member waits for the leader to reach it.
    while let Some(m) = &members
        && let Err(e) = cl.form(m.clone()).await
    {
        tracing::warn!(error = %e, "forming the cluster; retrying");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // Only the leader can write the base entries; the others get them through the log.
    // bootstrap() writes nothing once they exist, so every member stops once they arrive.
    loop {
        let (d, s) = (dir.clone(), suffixes.clone());
        match tokio::task::spawn_blocking(move || d.bootstrap(&s)).await {
            Ok(Ok(())) => break,
            Ok(Err(talaan_core::DirError::Referral(_) | talaan_core::DirError::Unavailable(_))) => {
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "cluster bootstrap"),
            Err(e) => tracing::warn!(error = %e, "cluster bootstrap task"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    tracing::info!(id, "cluster member ready");
    let Some(hooks) = hooks else { return };
    loop {
        let leading = talaan_raft::status(&raft).leader == Some(id);
        let was = hooks.leading.load(Ordering::SeqCst);
        if leading && !was {
            // At-least-once and in order: resend recent events, go live, then resend what was
            // written meanwhile. Receivers drop duplicates by the CloudEvent id.
            let (d, h) = (dir.clone(), hooks.clone());
            let _ = tokio::task::spawn_blocking(move || {
                let send = |after: u64, upto: u64| {
                    for ev in d
                        .store()
                        .events_after(after, (upto - after) as usize)
                        .unwrap_or_default()
                    {
                        h.inner.publish(&ev);
                    }
                };
                let head = match d.store().head() {
                    Ok(h) => h,
                    Err(e) => {
                        tracing::warn!(error = %e.0, "webhook resend after a leader change skipped");
                        0
                    }
                };
                send(head.saturating_sub(WEBHOOK_REPLAY), head);
                h.leading.store(true, Ordering::SeqCst);
                send(head, d.store().head().unwrap_or(head));
            })
            .await;
            tracing::info!(id, "leading: sending webhooks");
        } else if !leading && was {
            hooks.leading.store(false, Ordering::SeqCst);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// `[cluster.members]` as Raft members.
#[cfg(feature = "raft")]
fn cluster_members(
    c: &crate::config::ClusterConfig,
) -> std::collections::BTreeMap<u64, talaan_raft::Member> {
    c.members
        .iter()
        .map(|(k, m)| {
            (
                k.parse::<u64>().expect("checked by Config::load"),
                talaan_raft::Member {
                    raft_url: m.raft_url.clone(),
                    ldap_url: m.ldap_url.clone(),
                    api_url: m.api_url.clone(),
                    spki: None,
                },
            )
        })
        .collect()
}

/// What a peer said when a founder with new Raft state asked for its cluster status.
#[cfg(feature = "raft")]
#[derive(Debug, Clone, PartialEq)]
enum PeerAnswer {
    /// Not reachable (it may be starting too, or cut off).
    Unreachable,
    /// Reachable, and in no cluster yet.
    NoCluster,
    /// Reachable, and already in a cluster.
    InCluster,
}

/// Whether a founder whose Raft state is new may form the cluster.
#[cfg(feature = "raft")]
#[derive(Debug, PartialEq)]
enum Verdict {
    Form,
    /// Ask again: only this many members (counting itself) said "no cluster" so far.
    Wait(usize),
    /// A cluster exists: this founder lost its data.
    Refuse,
}

/// A founder with new Raft state cannot tell a fresh install from its own lost volume: both
/// are empty. Only the peers can. So it forms only when a MAJORITY of the members (counting
/// itself) positively say "no cluster": a running cluster keeps a majority that holds its
/// state, so it cannot also have a majority answering "no cluster". Any peer in a cluster
/// means this founder lost its data. Too few answers (peers starting, or a partition): wait.
#[cfg(feature = "raft")]
fn founder_verdict(answers: &[PeerAnswer], members: usize) -> Verdict {
    if answers.contains(&PeerAnswer::InCluster) {
        return Verdict::Refuse;
    }
    let no_cluster = 1 + answers
        .iter()
        .filter(|a| **a == PeerAnswer::NoCluster)
        .count();
    if no_cluster * 2 > members {
        Verdict::Form
    } else {
        Verdict::Wait(no_cluster)
    }
}

/// A founder whose Raft state is new must not form a cluster that already exists: that means it
/// lost its data, and with its old id it could vote twice in one term (split brain). It forms
/// only once a majority of the members report no cluster ([`founder_verdict`]); it asks for up
/// to `patience`, then gives up so the restart asks again (and the reason is in the log).
#[cfg(feature = "raft")]
async fn refuse_if_cluster_exists(
    members: &std::collections::BTreeMap<u64, talaan_raft::Member>,
    id: u64,
    secret: &str,
    ca: Option<&[u8]>,
    identity: Option<reqwest::Identity>,
    mode: &'static str,
    patience: std::time::Duration,
) -> Result<(), String> {
    let client = talaan_raft::http::client_builder_with_identity(ca, identity)?
        .build()
        .map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + patience;
    loop {
        // All peers at once, each capped at the time left: in a real partition requests time
        // out rather than fail fast, and one after another they would outlast the deadline.
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let each = left.clamp(
            std::time::Duration::from_millis(500),
            std::time::Duration::from_secs(3),
        );
        let mut asks = tokio::task::JoinSet::new();
        for (peer, m) in members.iter().filter(|(p, _)| **p != id) {
            let (client, peer, secret) = (client.clone(), *peer, secret.to_string());
            let url = format!("{}/raft/status", m.raft_url.trim_end_matches('/'));
            asks.spawn(async move { ask_peer(&client, &url, peer, &secret, mode, each).await });
        }
        let mut answers = Vec::new();
        while let Some(a) = asks.join_next().await {
            answers.push(a.map_err(|e| e.to_string())??);
        }
        match founder_verdict(&answers, members.len()) {
            Verdict::Form => return Ok(()),
            Verdict::Refuse => {
                return Err(
                    "another member already belongs to a cluster, but this member's Raft state \
                     is new: it lost its data. Give it a new id and add it with `talaan cluster add`"
                        .into(),
                );
            }
            Verdict::Wait(n) if std::time::Instant::now() >= deadline => {
                return Err(format!(
                    "this member's Raft state is new and only {n} of {} members answered that \
                     there is no cluster yet: not forming one without a majority (a lost founder \
                     cut off from the others must not start a second cluster). Restarting asks again.",
                    members.len()
                ));
            }
            Verdict::Wait(_) => {
                tracing::info!("waiting for a majority of the members to answer before forming");
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                tokio::time::sleep(left.min(std::time::Duration::from_secs(2))).await;
            }
        }
    }
}

/// What a founder reports when a peer refuses it, in the cluster's `mode`. In `secret` the peer
/// refused the secret. In `certs` and `both` the certificate is the admission path, so it refused this
/// member's certificate: it was not admitted, or this member has been removed.
#[cfg(feature = "raft")]
fn peer_refusal(peer: u64, mode: &str) -> String {
    match mode {
        "secret" => format!(
            "member {peer} refused the cluster secret: every member needs the same cluster.secret"
        ),
        _ => format!(
            "member {peer} refused this member: its certificate was not admitted (it may be removed, \
             or not signed by a pinned intermediate)"
        ),
    }
}

/// One peer's answer to a founder's question "is there a cluster?".
#[cfg(feature = "raft")]
async fn ask_peer(
    client: &reqwest::Client,
    url: &str,
    peer: u64,
    secret: &str,
    mode: &'static str,
    timeout: std::time::Duration,
) -> Result<PeerAnswer, String> {
    let r = match with_bearer(client.get(url).timeout(timeout), mode, secret)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) if e.is_connect() || e.is_timeout() => return Ok(PeerAnswer::Unreachable),
        Err(e) => return Err(format!("asking member {peer} for its cluster status: {e}")),
    };
    let status = r.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(peer_refusal(peer, mode));
    }
    // Not a success (503 while it starts, a proxy's error page): not an answer yet. It can't
    // vouch for "no cluster", so it counts like an unreachable member.
    if !status.is_success() {
        tracing::info!(peer, %status, "member did not answer with its cluster status yet");
        return Ok(PeerAnswer::Unreachable);
    }
    // A success we cannot read (another version mid-upgrade, a proxy's 200 page) is a real
    // problem, not a slow network: say so instead of waiting it out.
    match r.json::<talaan_raft::Status>().await {
        Ok(st) => Ok(if st.voters.is_empty() {
            PeerAnswer::NoCluster
        } else {
            PeerAnswer::InCluster
        }),
        // A body that stalls past the timeout is slow, not wrong: wait like other slow answers.
        Err(e) if e.is_timeout() => Ok(PeerAnswer::Unreachable),
        Err(e) => Err(format!(
            "member {peer} answered {status} with an unreadable cluster status: {e}"
        )),
    }
}

/// A pod mapped by `ordinal_ids` on an empty volume replaces a member of a RUNNING cluster
/// (it waits for `talaan cluster add`). If no member has a cluster, the mapping is a mistake,
/// e.g. on a new install: nobody would form it. Refuse instead of waiting forever.
#[cfg(feature = "raft")]
async fn refuse_unless_cluster_exists(
    members: &std::collections::BTreeMap<u64, talaan_raft::Member>,
    id: u64,
    secret: &str,
    ca: Option<&[u8]>,
    identity: Option<reqwest::Identity>,
    mode: &'static str,
) -> Result<(), String> {
    let client = talaan_raft::http::client_builder_with_identity(ca, identity)?
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .map_err(|e| e.to_string())?;
    for m in members.iter().filter(|(p, _)| **p != id).map(|(_, m)| m) {
        let url = format!("{}/raft/status", m.raft_url.trim_end_matches('/'));
        let Ok(r) = with_bearer(client.get(&url), mode, secret).send().await else {
            continue;
        };
        if let Ok(st) = r.json::<talaan_raft::Status>().await
            && !st.voters.is_empty()
        {
            return Ok(());
        }
    }
    Err(format!(
        "cluster.ordinal_ids maps this pod to id {id}, but no member has a running cluster: \
         ordinal_ids is only for replacing a member of a running cluster (then `talaan cluster \
         add {id}`). On a new cluster leave it empty."
    ))
}

/// Serve `app` on `l` in the background.
#[cfg(feature = "http")]
fn spawn_http<L>(l: L, app: axum::Router)
where
    L: axum::serve::Listener<Addr = SocketAddr>,
{
    use axum::serve::ListenerExt;
    // tap_io: ConnectInfo<SocketAddr> then works for any listener and carries the client.
    let l = l.tap_io(|_| {});
    tokio::spawn(async move {
        if let Err(e) =
            axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await
        {
            tracing::error!(error = %e, "http server stopped");
        }
    });
}

/// HTTPS on top of any TCP listener (plain or PROXY protocol). Handshakes run in their own
/// tasks with a time limit, so a slow or silent client never holds up the next one.
#[cfg(all(feature = "http", feature = "ldaps"))]
struct TlsListener {
    local: std::io::Result<SocketAddr>,
    rx: tokio::sync::mpsc::Receiver<(
        tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        SocketAddr,
    )>,
}

#[cfg(all(feature = "http", feature = "ldaps"))]
impl TlsListener {
    fn new<L>(
        mut inner: L,
        acc: talaan_ldap::TlsAcceptor,
        limit: std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Self
    where
        L: axum::serve::Listener<Io = tokio::net::TcpStream, Addr = SocketAddr>,
    {
        let local = inner.local_addr();
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let (io, peer) = inner.accept().await;
                // Over the cap: drop the connection rather than queue unbounded handshakes.
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    tracing::debug!(%peer, "too many TLS handshakes; connection dropped");
                    continue;
                };
                let (tx, acc) = (tx.clone(), acc.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(std::time::Duration::from_secs(10), acc.accept(io))
                        .await
                    {
                        Ok(Ok(s)) => {
                            let _ = tx.send((s, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Self { local, rx }
    }
}

#[cfg(all(feature = "http", feature = "ldaps"))]
impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accept task only stops with the runtime.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.local
            .as_ref()
            .map(|a| *a)
            .map_err(|e| std::io::Error::new(e.kind(), e.to_string()))
    }
}

#[cfg(all(test, feature = "raft", feature = "ldaps"))]
mod raft_cert_tests {
    use super::{cert_is_ca, cert_names, host_of, raft_cert_verifies};

    #[test]
    fn the_raft_certificate_must_name_this_member() {
        // testdata/raft-san.pem: SAN DNS:*.t-headless.ns.svc, IP:10.0.0.7 (no key needed).
        let cert = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/raft-san.pem");
        let named = |u: &str| cert_names(&cert, host_of(u)).unwrap();
        assert!(named("https://t-0.t-headless.ns.svc:7946"));
        assert!(named("https://10.0.0.7:7946"));
        assert!(
            !named("https://t-0.t-headless.other.svc:7946"),
            "other namespace"
        );
        assert!(!named("https://t-0:7946"), "a short name is not covered");
        assert!(!named("https://10.0.0.8:7946"));
        assert!(cert_names(std::path::Path::new("/nonexistent.pem"), "x").is_err());
    }

    /// A CA certificate as the Raft certificate is refused at start (0.6.3 warned): its private
    /// key would be in every member. Leaf certificates, with basicConstraints CA:FALSE or none
    /// at all, aren't.
    #[test]
    fn a_ca_certificate_as_the_raft_certificate_is_recognised() {
        let td = |f: &str| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(f)
        };
        assert!(cert_is_ca(&td("raft-ca.pem")).unwrap(), "CA:TRUE");
        assert!(!cert_is_ca(&td("raft-leaf.pem")).unwrap(), "CA:FALSE");
        assert!(
            !cert_is_ca(&td("raft-leaf-nobc.pem")).unwrap(),
            "no basicConstraints"
        );
        assert!(cert_is_ca(&td("nonexistent.pem")).is_err());
    }

    /// What each peer's handshake would refuse, checked at start (0.7.0): a certificate without
    /// serverAuth stops the start; one from another CA, expired, or not valid yet is logged and
    /// the server starts (those can pass: a clock, a CA bundle mid-rotation). The fixtures
    /// (raft-chain-*.pem) are a test CA and two leaves it issued, valid until 2126, no keys.
    #[test]
    fn the_raft_certificate_must_verify_against_the_raft_ca() {
        use rustls_pki_types::UnixTime;
        use std::time::Duration;
        let td = |f: &str| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(f)
        };
        let at = |secs| UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let now = at(1_800_000_000); // 2027
        let ca = td("raft-chain-ca.pem");
        let check = |cert: &str, when| raft_cert_verifies(&td(cert), &ca, when);
        assert!(check("raft-chain-leaf.pem", now).is_ok());
        let err = |cert: &str, when| check(cert, when).unwrap_err();
        let p = err("raft-leaf.pem", now);
        assert!(
            p.msg.contains("isn't issued by a CA in that file") && !p.stop,
            "{p:?}"
        );
        let p = err("raft-chain-client-only.pem", now);
        assert!(p.msg.contains("serverAuth") && p.stop, "{p:?}");
        let p = err("raft-chain-leaf.pem", at(7_000_000_000));
        assert!(p.msg.contains("has expired") && !p.stop, "{p:?}");
        let p = err("raft-chain-leaf.pem", at(1_000_000_000));
        assert!(p.msg.contains("isn't valid yet") && !p.stop, "{p:?}");
        // Out of its validity and without serverAuth: still refused (the time doesn't hide it).
        for when in [at(7_000_000_000), at(1_000_000_000)] {
            let p = err("raft-chain-client-only.pem", when);
            assert!(p.msg.contains("serverAuth") && p.stop, "{p:?}");
        }
        // A chain through an intermediate (raft-int-*.pem: root, intermediate with pathlen 0,
        // and a leaf; no keys): verifies when the certificate file carries the intermediate
        // after the leaf, and is logged (not refused) as an unknown issuer without it.
        let root = td("raft-int-root.pem");
        assert!(raft_cert_verifies(&td("raft-int-chain.pem"), &root, now).is_ok());
        let p = raft_cert_verifies(&td("raft-int-leaf-only.pem"), &root, now).unwrap_err();
        assert!(
            p.msg.contains("intermediate is missing") && !p.stop,
            "{p:?}"
        );
        let p =
            raft_cert_verifies(&td("raft-int-chain.pem"), &root, at(7_000_000_000)).unwrap_err();
        assert!(p.msg.contains("has expired") && !p.stop, "{p:?}");
        assert!(
            err("raft-chain-ca.pem", now).msg.contains("doesn't verify"),
            "a CA"
        );
        assert!(
            raft_cert_verifies(&td("raft-chain-leaf.pem"), &td("nonexistent.pem"), now)
                .unwrap_err()
                .stop
        );
    }

    /// The start-up checks that don't need this member's address, also for a member that joins
    /// (not in cluster.members): a CA certificate and one without serverAuth stop the start.
    #[test]
    fn a_joining_member_s_raft_certificate_is_checked_too() {
        use super::check_raft_cert;
        let td = |f: &str| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(f)
        };
        let ca = td("raft-chain-ca.pem");
        assert!(
            check_raft_cert(&td("raft-chain-ca.pem"), Some(&ca))
                .unwrap_err()
                .contains("CA certificate")
        );
        assert!(
            check_raft_cert(&td("raft-chain-client-only.pem"), Some(&ca))
                .unwrap_err()
                .contains("serverAuth")
        );
        assert!(check_raft_cert(&td("raft-chain-leaf.pem"), Some(&ca)).is_ok());
        // Another CA's leaf: logged, not refused.
        assert!(check_raft_cert(&td("raft-leaf.pem"), Some(&ca)).is_ok());
        assert!(check_raft_cert(&td("raft-chain-leaf.pem"), None).is_ok());
    }

    /// basicConstraints parsed by hand: CA:TRUE with a pathLen, an explicit FALSE, none, and
    /// cut-off input.
    #[test]
    fn basic_constraints_edge_cases() {
        use super::basic_constraints_ca;
        // OID 2.5.29.19, critical TRUE, OCTET STRING { SEQUENCE { BOOLEAN TRUE, INTEGER 0 } }
        let ca_path = [
            0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01,
            0xff, 0x02, 0x01, 0x00,
        ];
        assert!(basic_constraints_ca(&ca_path));
        let explicit_false = [
            0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0x00,
        ];
        assert!(!basic_constraints_ca(&explicit_false));
        assert!(!basic_constraints_ca(&[0x30, 0x00]));
        assert!(!basic_constraints_ca(&ca_path[..9]), "cut off");
    }

    #[test]
    fn host_of_a_url() {
        assert_eq!(host_of("https://a.b.svc:7946/raft"), "a.b.svc");
        assert_eq!(host_of("https://[fd00::1]:7946"), "fd00::1");
        assert_eq!(host_of("http://a"), "a");
    }
}

#[cfg(all(test, feature = "raft"))]
mod founder_tests {
    use super::{PeerAnswer::*, Verdict, founder_verdict};

    #[test]
    fn a_new_founder_forms_only_with_a_majority_saying_no_cluster() {
        // A single server is its own majority.
        assert_eq!(founder_verdict(&[], 1), Verdict::Form);
        // Fresh install, peers up: form.
        assert_eq!(founder_verdict(&[NoCluster, NoCluster], 3), Verdict::Form);
        assert_eq!(
            founder_verdict(&[NoCluster, Unreachable], 3),
            Verdict::Form,
            "2 of 3"
        );
        // Nobody answered: a fresh install still starting, or a lost founder cut off. Wait.
        assert_eq!(
            founder_verdict(&[Unreachable, Unreachable], 3),
            Verdict::Wait(1)
        );
        assert_eq!(founder_verdict(&[Unreachable], 2), Verdict::Wait(1));
        // 5 members: itself and one peer are not a majority.
        assert_eq!(
            founder_verdict(&[NoCluster, Unreachable, Unreachable, Unreachable], 5),
            Verdict::Wait(2)
        );
        assert_eq!(
            founder_verdict(&[NoCluster, NoCluster, Unreachable, Unreachable], 5),
            Verdict::Form
        );
        // Any peer in a cluster: this founder lost its data.
        assert_eq!(
            founder_verdict(&[InCluster, Unreachable], 3),
            Verdict::Refuse
        );
        assert_eq!(founder_verdict(&[NoCluster, InCluster], 3), Verdict::Refuse);
    }

    #[tokio::test]
    async fn no_answers_means_no_cluster_is_formed() {
        let m = |port: u16| talaan_raft::Member {
            raft_url: format!("http://127.0.0.1:{port}"),
            ldap_url: "ldap://x:389".into(),
            api_url: format!("http://127.0.0.1:{port}"),
            spki: None,
        };
        // Ports nothing listens on: connection refused at once.
        let members = std::collections::BTreeMap::from([(1, m(1)), (2, m(9)), (3, m(19))]);
        let e = super::refuse_if_cluster_exists(
            &members,
            1,
            "s",
            None,
            None,
            "secret",
            std::time::Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(e.contains("only 1 of 3 members"), "{e}");
        // A real partition: peers that take the connection but never answer (requests time out
        // instead of failing fast). Six of them are asked at once, so a round stays short.
        let mut silent = Vec::new();
        let mut seven = std::collections::BTreeMap::from([(1, m(1))]);
        for id in 2..=7 {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            seven.insert(id, m(l.local_addr().unwrap().port()));
            silent.push(l); // kept open, never accepted: the kernel completes the handshake
        }
        let t = std::time::Instant::now();
        let e = super::refuse_if_cluster_exists(
            &seven,
            1,
            "s",
            None,
            None,
            "secret",
            std::time::Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(e.contains("only 1 of 7 members"), "{e}");
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "peers asked one after another: {:?}",
            t.elapsed()
        );
        drop(silent);
        // A peer that answers, but not with a status (503 while it starts): not an answer.
        let busy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut c, _)) = busy.accept().await {
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf).await;
                let _ = c
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        });
        // A 200 that is not a status (version skew, a proxy's page): a hard error, not a wait.
        let odd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let odd_port = odd.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut c, _)) = odd.accept().await {
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf).await;
                let _ = c
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 6\r\nconnection: close\r\n\r\n<html>")
                    .await;
            }
        });
        let skew = std::collections::BTreeMap::from([(1, m(1)), (2, m(odd_port))]);
        let t = std::time::Instant::now();
        let e = super::refuse_if_cluster_exists(
            &skew,
            1,
            "s",
            None,
            None,
            "secret",
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "an unreadable 200 fails at once, it is not waited out: {:?}",
            t.elapsed()
        );
        assert!(
            e.contains("answered 200 OK with an unreadable cluster status"),
            "{e}"
        );
        // A 200 whose body stalls: slow, not wrong, so it waits like other slow answers.
        let stall = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut held = Vec::new();
            while let Ok((mut c, _)) = stall.accept().await {
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf).await;
                let _ = c
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{")
                    .await;
                held.push(c); // never finish the body
            }
        });
        let slow = std::collections::BTreeMap::from([(1, m(1)), (2, m(stall_port))]);
        let e = super::refuse_if_cluster_exists(
            &slow,
            1,
            "s",
            None,
            None,
            "secret",
            std::time::Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(
            e.contains("only 1 of 2 members"),
            "a stalling body waits: {e}"
        );
        let three = std::collections::BTreeMap::from([(1, m(1)), (2, m(busy_port)), (3, m(19))]);
        let e = super::refuse_if_cluster_exists(
            &three,
            1,
            "s",
            None,
            None,
            "secret",
            std::time::Duration::ZERO,
        )
        .await
        .unwrap_err();
        assert!(
            e.contains("only 1 of 3 members"),
            "a 503 waits, it does not abort: {e}"
        );
        let alone = std::collections::BTreeMap::from([(1, m(1))]);
        assert!(
            super::refuse_if_cluster_exists(
                &alone,
                1,
                "s",
                None,
                None,
                "secret",
                std::time::Duration::ZERO
            )
            .await
            .is_ok(),
            "a single server forms"
        );
    }
}

/// Adds Strict-Transport-Security to every response (`value`: from `HttpConfig::hsts`).
#[cfg(feature = "http")]
fn hsts_layer(app: axum::Router, value: Option<String>) -> axum::Router {
    let Some(v) = value.and_then(|v| axum::http::HeaderValue::from_str(&v).ok()) else {
        return app;
    };
    app.layer(axum::middleware::map_response(
        move |mut r: axum::response::Response| {
            let v = v.clone();
            async move {
                r.headers_mut()
                    .insert(axum::http::header::STRICT_TRANSPORT_SECURITY, v);
                r
            }
        },
    ))
}

/// Operator warnings from talaan-core (e.g. a stored hash too costly to check) into the log.
fn warnings_to_log() -> talaan_core::WarningSink {
    Arc::new(|m: &str| tracing::warn!("{m}"))
}

/// Password checks hold `m_kib` each, up to `max` at once. Refuse to start when that (plus room
/// for the rest of the server) can't fit the container's memory limit: an out-of-memory kill
/// loop is worse than a clear error. Unlimited or unknown: a line in the log.
fn check_hash_memory(m_kib: u32, max: usize, limit: Option<u64>) -> Result<(), String> {
    const HEADROOM: u64 = 64 << 20;
    let need = u64::from(m_kib) * 1024 * max as u64;
    tracing::info!(
        "password: Argon2id at {m_kib} KiB per check, up to {max} at once: {} MiB for password checks{}",
        need >> 20,
        limit
            .map(|l| format!(" (memory limit {} MiB)", l >> 20))
            .unwrap_or_default()
    );
    match limit {
        Some(l) if need + HEADROOM > l => Err(format!(
            "password: {max} password checks at once × {m_kib} KiB = {} MiB, plus {} MiB for the server, \
             exceeds the memory limit of {} MiB: raise the limit, lower password.argon2_memory_kib, \
             or lower limits.max_concurrent_hashes",
            need >> 20,
            HEADROOM >> 20,
            l >> 20
        )),
        _ => Ok(()),
    }
}

/// This process's memory limit in bytes (container or systemd unit), from cgroup v2 or v1.
fn cgroup_memory_limit() -> Option<u64> {
    memory_limit_with(|p| std::fs::read_to_string(p).ok())
}

/// `cgroup_memory_limit` with file reads as a function (tests).
fn memory_limit_with(read: impl Fn(&str) -> Option<String>) -> Option<u64> {
    let own = read("/proc/self/cgroup").unwrap_or_default();
    // v2 ("0::/system.slice/talaan.service", "/" in a container): the effective limit is the
    // smallest memory.max from our cgroup up to the root ("max" = none on that level).
    if let Some(p) = own.lines().find_map(|l| l.strip_prefix("0::")) {
        let mut dir = p.trim().trim_end_matches('/').to_string();
        let mut best: Option<u64> = None;
        loop {
            if let Some(l) = read(&format!("/sys/fs/cgroup{dir}/memory.max"))
                .and_then(|s| parse_memory_limit(&s))
            {
                best = Some(best.map_or(l, |b| b.min(l)));
            }
            match dir.rfind('/') {
                Some(i) => dir.truncate(i),
                None => break,
            }
        }
        if best.is_some() {
            return best;
        }
    }
    // v1 (or a hybrid host without the v2 memory controller): our own memory cgroup, then the
    // mount's root (a container sees its own cgroup there).
    let v1 = |dir: &str| {
        read(&format!("/sys/fs/cgroup/memory{dir}/memory.limit_in_bytes"))
            .and_then(|s| parse_memory_limit(&s))
    };
    own.lines()
        .find_map(|l| {
            let (_, rest) = l.split_once(':')?;
            let (ctrls, path) = rest.split_once(':')?;
            ctrls
                .split(',')
                .any(|c| c == "memory")
                .then(|| path.trim().trim_end_matches('/'))
        })
        .and_then(&v1)
        .or_else(|| v1(""))
}

fn parse_memory_limit(s: &str) -> Option<u64> {
    // cgroup v1 reports "no limit" as a huge number near i64::MAX.
    s.trim().parse::<u64>().ok().filter(|&b| b < (1 << 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_memory_fits_the_container_or_refuses() {
        assert_eq!(parse_memory_limit("max\n"), None, "cgroup v2: no limit");
        assert_eq!(parse_memory_limit("268435456\n"), Some(256 << 20));
        assert_eq!(
            parse_memory_limit("9223372036854771712"),
            None,
            "cgroup v1: no limit"
        );
        // 4 × 19 MiB + 64 MiB fits 256 MiB; 4 × 64 MiB + 64 MiB doesn't; no limit always fits.
        assert!(check_hash_memory(19456, 4, Some(256 << 20)).is_ok());
        let e = check_hash_memory(65536, 4, Some(256 << 20)).unwrap_err();
        assert!(e.contains("exceeds the memory limit of 256 MiB"), "{e}");
        assert!(check_hash_memory(1 << 20, 16, None).is_ok());
    }

    #[test]
    fn the_memory_limit_is_found_on_cgroup_v2_v1_and_in_a_systemd_unit() {
        let fs = |files: &'static [(&'static str, &'static str)]| {
            move |p: &str| {
                files
                    .iter()
                    .find(|(n, _)| *n == p)
                    .map(|(_, v)| v.to_string())
            }
        };
        // A container on v2: its own cgroup is the namespace root.
        let v2 = fs(&[
            ("/proc/self/cgroup", "0::/\n"),
            ("/sys/fs/cgroup/memory.max", "268435456\n"),
        ]);
        assert_eq!(memory_limit_with(v2), Some(256 << 20));
        // The systemd unit on v2 (MemoryMax=): the service's own file, not the root's "max";
        // a smaller limit on a parent slice wins.
        let unit = fs(&[
            ("/proc/self/cgroup", "0::/system.slice/talaan.service\n"),
            (
                "/sys/fs/cgroup/system.slice/talaan.service/memory.max",
                "536870912\n",
            ),
            ("/sys/fs/cgroup/system.slice/memory.max", "268435456\n"),
            ("/sys/fs/cgroup/memory.max", "max\n"),
        ]);
        assert_eq!(memory_limit_with(unit), Some(256 << 20));
        let unlimited = fs(&[
            ("/proc/self/cgroup", "0::/\n"),
            ("/sys/fs/cgroup/memory.max", "max\n"),
        ]);
        assert_eq!(memory_limit_with(unlimited), None);
        // v1, no memory.max anywhere (the v1 branch used to be unreachable).
        let v1 = fs(&[
            ("/proc/self/cgroup", "12:memory:/kubepods/pod1/c1\n0::/\n"),
            ("/sys/fs/cgroup/memory/memory.limit_in_bytes", "134217728\n"),
        ]);
        assert_eq!(memory_limit_with(v1), Some(128 << 20));
        let v1_none = fs(&[
            ("/proc/self/cgroup", "4:cpu,memory:/\n"),
            (
                "/sys/fs/cgroup/memory/memory.limit_in_bytes",
                "9223372036854771712\n",
            ),
        ]);
        assert_eq!(memory_limit_with(v1_none), None);
        assert_eq!(
            memory_limit_with(fs(&[])),
            None,
            "no cgroup files at all (macOS, Windows)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_root_dse_names_this_servers_version() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            suffix: "dc=example,dc=org".into(),
            data_dir: tmp.path().into(),
            admin_password: Some("long-enough-pass".into()),
            ..Config::default()
        };
        cfg.ldap.listen = "127.0.0.1:0".into();
        cfg.http.listen = "127.0.0.1:0".into();
        cfg.resolve().unwrap();
        let r = start_with(&cfg, &StartOptions::default()).await.unwrap();
        let dse = r.directory.root_dse();
        assert_eq!(dse.first("vendorVersion"), Some(env!("CARGO_PKG_VERSION")));
        assert_eq!(dse.first("vendorName"), Some("Talaan"));
    }

    #[tokio::test]
    async fn a_cluster_member_without_a_paging_key_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        // No resolve(): the refusal must hold for a caller that skips it.
        let mut cfg: crate::config::Config = toml::from_str("[cluster]\nsecret = \"s\"\n").unwrap();
        cfg.data_dir = dir.path().into();
        match start_with(&cfg, &StartOptions::default()).await {
            Err(e) => assert!(e.contains("paging_key_file"), "{e}"),
            Ok(_) => panic!("a cluster member started without a paging key"),
        }
    }

    #[cfg(feature = "metrics")]
    #[test]
    fn the_paged_history_counter_is_added_before_the_eof_marker() {
        let p = talaan_ldap::Paging::random();
        let body = "# TYPE talaan_entries gauge\ntalaan_entries 1\n# EOF\n".to_string();
        let out = with_paging_metrics(body, &p);
        assert!(
            out.ends_with("talaan_ldap_paged_history_pages_total 0\n# EOF\n"),
            "{out}"
        );
        assert!(
            out.contains("# TYPE talaan_ldap_paged_history_pages counter\n"),
            "{out}"
        );
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn hsts_is_on_every_response_only_when_set() {
        let serve = |value: Option<String>| async move {
            let app = hsts_layer(
                axum::Router::new().route("/livez", axum::routing::get(|| async { "ok" })),
                value,
            );
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            a
        };
        let get = |p: &str| format!("GET {p} HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n");
        let hsts = |head: &str| {
            head.lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("strict-transport-security"))
                })
                .map(|(_, v)| v.trim().to_string())
        };
        let on = serve(Some("max-age=31536000".into())).await;
        for p in ["/livez", "/nope"] {
            // Every answer carries it, a not-found too.
            let (_, head, _) = http(on, &get(p)).await;
            assert_eq!(hsts(&head).as_deref(), Some("max-age=31536000"), "{p}");
        }
        let off = serve(None).await;
        let (_, head, _) = http(off, &get("/livez")).await;
        assert_eq!(hsts(&head), None);
    }

    #[cfg(any(
        feature = "raft",
        feature = "metrics",
        all(feature = "web", feature = "gateway")
    ))]
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// The status line answering a POST of `len` body bytes (spaces: not valid Raft JSON) to
    /// `path`. The server may answer 413 and close before the whole body is sent.
    #[cfg(feature = "raft")]
    async fn post_status(addr: SocketAddr, path: &str, len: usize) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
             authorization: Bearer {}\r\ncontent-length: {len}\r\n\r\n",
            "s".repeat(32)
        );
        c.write_all(head.as_bytes()).await.unwrap();
        let _ = c.write_all(&vec![b' '; len]).await;
        let mut buf = [0u8; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), c.read(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        String::from_utf8_lossy(&buf[..n])
            .lines()
            .next()
            .unwrap_or_default()
            .to_string()
    }

    /// A one-member cluster with `[cluster] max_message_mib = 1`: Raft on its own port, or (the
    /// 0.4 layout) on the HTTP port.
    #[cfg(feature = "raft")]
    async fn one_member(own_port: bool) -> (Running, tempfile::TempDir) {
        let (cfg, tmp) = member_config(own_port, true);
        (
            start_with(&cfg, &StartOptions::default()).await.unwrap(),
            tmp,
        )
    }

    /// A one-member cluster's config: Raft on its own port, or on the HTTP port (the 0.4
    /// layout, with `legacy_raft_on_http_port` as `legacy` says).
    #[cfg(feature = "raft")]
    fn member_config(own_port: bool, legacy: bool) -> (Config, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let (http, raft) = (free_port(), free_port());
        let raft_url = if own_port {
            format!("http://127.0.0.1:{raft}")
        } else {
            format!("http://127.0.0.1:{http}")
        };
        let own = if own_port {
            format!("raft_listen = \"127.0.0.1:{raft}\"\ninsecure_raft = true\n")
        } else {
            format!("legacy_raft_on_http_port = {legacy}\n")
        };
        let text = format!(
            "suffix = \"dc=example,dc=org\"\nadmin_password = \"long-enough-pass\"\n\
             api_token = \"{token}\"\n[ldap]\nlisten = \"127.0.0.1:0\"\n\
             [http]\nlisten = \"127.0.0.1:{http}\"\n[cluster]\nid = 1\nsecret = \"{secret}\"\n\
             max_message_mib = 1\n{own}[cluster.members]\n1 = {{ raft_url = \"{raft_url}\", \
             ldap_url = \"ldap://127.0.0.1:389\", api_url = \"http://127.0.0.1:{http}\" }}\n",
            token = "t".repeat(48),
            secret = "s".repeat(32),
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.data_dir = tmp.path().into();
        cfg.ldap.paging_key = Some(crate::config::SecretKey::for_tests());
        cfg.resolve().unwrap();
        (cfg, tmp)
    }

    /// With enforcement on (the default), an admin's /ui/api reset with
    /// must_change marks the user, and forward-auth then refuses them with the reason header.
    #[cfg(all(feature = "web", feature = "gateway"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_must_change_user_is_refused_by_the_gateway() {
        let (st, head) = must_change_at_the_gateway("").await;
        assert_eq!(st, 403, "{head}");
        assert!(
            head.contains("x-talaan-reason: password-change-required"),
            "{head}"
        );
        assert!(!head.contains("location:"), "{head}");
    }

    /// The same with `[gateway] change_password_url`: a 303 there.
    #[cfg(all(feature = "web", feature = "gateway"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_must_change_user_is_sent_to_change_password_url() {
        let (st, head) = must_change_at_the_gateway(
            "change_password_url = \"https://id.example.org/ui/change-password\"\n",
        )
        .await;
        assert_eq!(st, 303, "{head}");
        assert!(
            head.contains("location: https://id.example.org/ui/change-password"),
            "{head}"
        );
    }

    /// A stored hash too costly to check (imported before 0.6.0; here over the caps, t=11): every
    /// login with it is counted in talaan_password_checks_skipped_total, and the log names the
    /// account once (rate-limited), so it isn't a silent "wrong password".
    #[cfg(feature = "metrics")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hash_too_costly_to_check_is_counted_and_logged_once() {
        use talaan_core::EntryStore;
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let ted = "uid=ted,dc=example,dc=org";
        {
            // Planted straight into the store: an import of it is refused since core 0.4.13.
            let s = RedbStore::open(&data.join("talaan.redb")).unwrap();
            let e = talaan_core::Entry::new(ted)
                .with("objectClass", &["inetOrgPerson"])
                .with("uid", &["ted"])
                .with("cn", &["Ted"])
                .with("sn", &["T"])
                .with(
                    "userPassword",
                    &["{ARGON2}$argon2id$v=19$m=19456,t=11,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"],
                );
            s.import(&talaan_core::DirectoryEvent {
                seq: s.head().unwrap() + 1,
                at_ms: 1,
                actor: "cn=admin,dc=example,dc=org".into(),
                dn: ted.into(),
                kind: talaan_core::EventKind::Added,
                entry: Some(e),
                from: None,
            })
            .unwrap();
        }
        let http_port = free_port();
        let text = format!(
            "suffix = \"dc=example,dc=org\"\nadmin_password = \"long-enough-pass\"\n\
             [ldap]\nlisten = \"127.0.0.1:0\"\n[http]\nlisten = \"127.0.0.1:{http_port}\"\n\
             [modules]\nmetrics = true\n"
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.data_dir = data;
        cfg.resolve().unwrap();
        let r = start_with(&cfg, &StartOptions::default()).await.unwrap();

        // The log, captured on this thread: the binds below run here.
        #[derive(Clone, Default)]
        struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        {
            let _g = tracing::subscriber::set_default(sub);
            let c = talaan_core::Client::default();
            assert!(r.directory.bind(&c, ted, "anything").is_err());
            assert!(r.directory.bind(&c, ted, "anything").is_err());
        }
        let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            log.matches("password check skipped for").count(),
            1,
            "{log}"
        );
        assert!(log.contains("WARN") && log.contains(ted), "{log}");

        let (st, _, body) = http(
            r.http_addr.expect("http"),
            "GET /metrics HTTP/1.1\r\nhost: m.test\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(st, 200);
        assert!(
            body.contains(r#"talaan_password_checks_skipped_total{reason="over_budget"} 2"#),
            "{body}"
        );
    }

    /// Starts web + gateway (`gateway_extra` appended to `[gateway]`), resets Ann through /ui/api
    /// with must_change, and returns /gateway/auth's status and lower-cased head for her.
    #[cfg(all(feature = "web", feature = "gateway"))]
    async fn must_change_at_the_gateway(gateway_extra: &str) -> (u16, String) {
        let tmp = tempfile::tempdir().unwrap();
        let assets = tmp.path().join("ui");
        std::fs::create_dir_all(&assets).unwrap();
        std::fs::write(assets.join("index.html"), "<div id=root></div>").unwrap();
        let http_port = free_port();
        let text = format!(
            "suffix = \"dc=example,dc=org\"\nadmin_password = \"long-enough-pass\"\n\
             [ldap]\nlisten = \"127.0.0.1:0\"\n[http]\nlisten = \"127.0.0.1:{http_port}\"\n\
             [modules]\nweb = true\ngateway = true\n[web]\nui = \"tailwind\"\nassets_dir = '{a}'\n\
             [gateway]\ncache_ttl = \"30s\"\n{gateway_extra}",
            a = assets.display(),
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.data_dir = tmp.path().join("data");
        cfg.ldap.paging_key = Some(crate::config::SecretKey::for_tests());
        cfg.resolve().unwrap();
        let r = start_with(&cfg, &StartOptions::default()).await.unwrap();
        let a = r.http_addr.expect("http");
        let dn = "uid=ann,ou=people,dc=example,dc=org";
        let admin = talaan_core::Principal::Admin("cn=test".into());
        let ou = talaan_core::Entry::new("ou=people,dc=example,dc=org")
            .with("objectClass", &["organizationalUnit"])
            .with("ou", &["people"]);
        let _ = r.directory.add(&admin, ou); // may exist already
        r.directory
            .add(
                &admin,
                talaan_core::Entry::new(dn)
                    .with("objectClass", &["inetOrgPerson"])
                    .with("uid", &["ann"])
                    .with("cn", &["Ann"])
                    .with("sn", &["A"])
                    .with("userPassword", &["ann-password-1"]),
            )
            .unwrap();
        // Basic credentials, base64 of "ann:<password>".
        let gw = async |b: &str| {
            http(
                a,
                &format!(
                    "GET /gateway/auth HTTP/1.1\r\nhost: app.test\r\nconnection: close\r\n\
                     authorization: Basic {b}\r\n\r\n"
                ),
            )
            .await
        };
        assert_eq!(gw("YW5uOmFubi1wYXNzd29yZC0x").await.0, 200); // ann:ann-password-1

        // The configured admin resets Ann's password through /ui/api, asking for a new one.
        let post = |path: &str, extra: &str, body: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nhost: ui.test\r\nconnection: close\r\n\
                 sec-fetch-site: same-origin\r\ncontent-type: application/json\r\n{extra}\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let (st, head, body) = http(
            a,
            &post(
                "/ui/api/session",
                "",
                r#"{"username":"cn=admin,dc=example,dc=org","password":"long-enough-pass"}"#,
            ),
        )
        .await;
        assert_eq!(st, 200, "{head}");
        let cookie = head
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                    .map(|(_, v)| v.trim().split(';').next().unwrap().to_string())
            })
            .unwrap();
        let csrf = serde_json::from_str::<serde_json::Value>(&body).unwrap()["csrf"]
            .as_str()
            .unwrap()
            .to_string();
        let reset = format!(r#"{{"dn":"{dn}","new":"Ann-reset-pw-1","must_change":true}}"#);
        let (st, head, body) = http(
            a,
            &post(
                "/ui/api/password/reset",
                &format!("cookie: {cookie}\r\nx-csrf-token: {csrf}\r\n"),
                &reset,
            ),
        )
        .await;
        assert!((200..300).contains(&st), "{head}\n{body}");
        assert!(r.directory.must_change_password(dn));

        // Forward-auth: never a 200 (talaan-gateway 0.5.1 gave one), and no identity headers.
        let (st, head, _) = gw("YW5uOkFubi1yZXNldC1wdy0x").await; // ann:Ann-reset-pw-1
        let head = head.to_ascii_lowercase();
        assert!(!head.contains("x-talaan-user"), "{head}");
        (st, head)
    }

    #[cfg(feature = "raft")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_http_raft_on_the_http_port_needs_the_legacy_flag() {
        // 0.6.0: the 0.4 layout (no raft_listen, no http.tls_cert) is refused without the flag.
        let (cfg, _t) = member_config(false, false);
        let e = start_with(&cfg, &StartOptions::default())
            .await
            .err()
            .unwrap();
        assert!(e.contains("legacy_raft_on_http_port = true"), "{e}");
    }

    /// A cluster write is timed: the Raft apply histogram in /metrics counts it. (The series are
    /// pre-created at zero, so the count must be read, not just the name.)
    #[cfg(all(feature = "raft", feature = "metrics"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cluster_write_is_timed_in_the_raft_histograms() {
        let (r, _t) = one_member(true).await;
        let dir = r.directory.clone();
        tokio::task::spawn_blocking(move || {
            let admin = talaan_core::Principal::Admin("cn=test".into());
            let ou = || {
                talaan_core::Entry::new("ou=people,dc=example,dc=org")
                    .with("objectClass", &["organizationalUnit"])
                    .with("ou", &["people"])
            };
            // The single member elects itself after start (about 20 s on a loaded machine): retry.
            let mut last = String::new();
            for _ in 0..300 {
                match dir.add(&admin, ou()) {
                    Ok(_) => return,
                    // An earlier attempt committed before it reported an error.
                    Err(e) if format!("{e:?}").contains("AlreadyExists") => return,
                    Err(e) => last = format!("{e:?}"),
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("the cluster write never landed: {last}");
        })
        .await
        .unwrap();
        let (st, _, body) = http(
            r.http_addr.expect("http"),
            "GET /metrics HTTP/1.1\r\nhost: m.test\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(st, 200);
        let count = body
            .lines()
            .find(|l| l.starts_with(r#"talaan_raft_apply_seconds_count{kind="events"}"#))
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse::<f64>().ok());
        assert!(count.is_some_and(|c| c >= 1.0), "{body}");
    }

    /// One HTTP/1.1 exchange (Connection: close): status, raw head, body.
    #[cfg(feature = "http")]
    async fn http(addr: SocketAddr, req: &str) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (status, head.to_string(), body.to_string())
    }

    /// `[web] ui = "tailwind"`: the built files under /ui (index.html with a fresh CSP nonce, deep
    /// links), /ui/api beside them, and in a cluster the configured admin's /ui/api/cluster from
    /// talaan-raft's status.
    #[cfg(all(feature = "web", feature = "raft"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_tailwind_ui_is_served_with_its_api_and_cluster_status() {
        let tmp = tempfile::tempdir().unwrap();
        let assets = tmp.path().join("ui");
        std::fs::create_dir_all(assets.join("assets")).unwrap();
        std::fs::write(
            assets.join("index.html"),
            r#"<meta name="csp-nonce" content="__CSP_NONCE__"><div id=root></div>"#,
        )
        .unwrap();
        std::fs::write(assets.join("assets/app-1.js"), "1").unwrap();
        let (http_port, raft_port) = (free_port(), free_port());
        let text = format!(
            "suffix = \"dc=example,dc=org\"\nadmin_password = \"long-enough-pass\"\n\
             api_token = \"{token}\"\n\
             [ldap]\nlisten = \"127.0.0.1:0\"\n[http]\nlisten = \"127.0.0.1:{http_port}\"\n\
             [modules]\nweb = true\napi = true\nscim = true\n[web]\nui = \"tailwind\"\nassets_dir = '{a}'\n\
             [cluster]\nid = 1\nsecret = \"{secret}\"\nraft_listen = \"127.0.0.1:{raft_port}\"\n\
             insecure_raft = true\n[cluster.members]\n1 = {{ raft_url = \"http://127.0.0.1:{raft_port}\", \
             ldap_url = \"ldap://127.0.0.1:389\", api_url = \"http://127.0.0.1:{http_port}\" }}\n",
            a = assets.display(),
            token = "t".repeat(48),
            secret = "s".repeat(32),
        );
        let mut cfg: Config = toml::from_str(&text).unwrap();
        cfg.data_dir = tmp.path().join("data");
        cfg.ldap.paging_key = Some(crate::config::SecretKey::for_tests());
        cfg.resolve().unwrap();
        let r = start_with(&cfg, &StartOptions::default()).await.unwrap();
        let a = r.http_addr.expect("http");
        let get = |path: &str, extra: &str| {
            format!("GET {path} HTTP/1.1\r\nhost: ui.test\r\nconnection: close\r\n{extra}\r\n")
        };

        // The app's page, with the nonce filled in and the same nonce in the CSP.
        let (st, head, body) = http(a, &get("/ui/", "accept: text/html\r\n")).await;
        assert_eq!(st, 200, "{head}");
        assert!(body.contains("id=root") && !body.contains("__CSP_NONCE__"));
        let nonce = head
            .split("'nonce-")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        assert!(body.contains(nonce));
        // A deep link is the app's page; a hashed asset is a file.
        assert_eq!(
            http(a, &get("/ui/people/x", "accept: text/html\r\n"))
                .await
                .0,
            200
        );
        let (st, head, body) = http(a, &get("/ui/assets/app-1.js", "")).await;
        assert_eq!((st, body.as_str()), (200, "1"));
        assert!(head.to_ascii_lowercase().contains("immutable"));
        // The API beside it: not signed in is its problem, never the app's page.
        let (st, head, _) = http(a, &get("/ui/api/me", "accept: text/html\r\n")).await;
        assert_eq!(st, 401);
        assert!(head.to_ascii_lowercase().contains("problem+json"));

        // Signs in through /ui/api/session; returns the session cookie.
        let sign_in = async |user: &str, pw: &str| {
            let body = format!(r#"{{"username":"{user}","password":"{pw}"}}"#);
            let (st, head, _) = http(
                a,
                &format!(
                    "POST /ui/api/session HTTP/1.1\r\nhost: ui.test\r\nconnection: close\r\n\
                     sec-fetch-site: same-origin\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
            .await;
            assert_eq!(st, 200, "sign in as {user}: {head}");
            head.lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                        .map(|(_, v)| v.trim())
                })
                .and_then(|c| c.split(';').next())
                .unwrap()
                .to_string()
        };
        // The configured admin signs in and sees this one-member cluster.
        let cookie = sign_in("cn=admin,dc=example,dc=org", "long-enough-pass").await;
        let mut last = (0, String::new());
        for _ in 0..100 {
            let (st, _, b) =
                http(a, &get("/ui/api/cluster", &format!("cookie: {cookie}\r\n"))).await;
            last = (st, b);
            if last.0 == 200 && last.1.contains("\"leader\":1") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(last.1.contains("\"voters\":[1]"), "{last:?}");

        // The UI's session cookie is never a credential for the other HTTP APIs, even sent by
        // hand (browsers keep it to Path=/ui): no Authorization, so 401.
        for path in ["/api/v1/search?filter=(uid=*)", "/scim/v2/Users"] {
            let (st, head, _) = http(a, &get(path, &format!("cookie: {cookie}\r\n"))).await;
            assert_eq!(st, 401, "{path} with the admin's UI cookie: {head}");
        }

        // A signed-in user who isn't the configured admin: no cluster status. (The founder creates
        // ou=people once the cluster has formed: retry until it's there.)
        let ann_entry = talaan_core::Entry::new("uid=ann,ou=people,dc=example,dc=org")
            .with("objectClass", &["inetOrgPerson"])
            .with("uid", &["ann"])
            .with("cn", &["Ann"])
            .with("sn", &["A"])
            .with("userPassword", &["ann-password-1"]);
        let admin = talaan_core::Principal::Admin("cn=test".into());
        let mut added: Result<(), _> = Err(talaan_core::DirError::NoSuchObject);
        for _ in 0..50 {
            // A cluster write blocks on Raft: off the async threads.
            let (d, who, e) = (r.directory.clone(), admin.clone(), ann_entry.clone());
            added = tokio::task::spawn_blocking(move || d.add(&who, e))
                .await
                .unwrap()
                .map(|_| ());
            if added.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        added.unwrap();
        let ann = sign_in("ann", "ann-password-1").await;
        let (st, _, b) = http(a, &get("/ui/api/cluster", &format!("cookie: {ann}\r\n"))).await;
        assert_eq!(st, 403, "{b}");
        assert!(b.contains("forbidden"), "{b}");
    }

    #[cfg(feature = "raft")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn max_message_mib_is_enforced_on_both_raft_routers() {
        // Raft on its own port.
        let (r, _t) = one_member(true).await;
        let a = r.raft_addr.expect("raft_listen");
        let big = post_status(a, "/raft/snapshot", 2 * 1024 * 1024).await;
        assert!(big.contains(" 413 "), "over the 1 MiB limit: {big}");
        let small = post_status(a, "/raft/snapshot", 512 * 1024).await;
        assert!(!small.contains(" 413 "), "under the limit: {small}");
        // The 0.4 layout: Raft on the HTTP port.
        let (r, _t) = one_member(false).await;
        let a = r.http_addr.expect("http");
        let big = post_status(a, "/raft/snapshot", 2 * 1024 * 1024).await;
        assert!(
            big.contains(" 413 "),
            "over the limit on the HTTP port: {big}"
        );
    }

    #[cfg(feature = "gateway")]
    #[test]
    fn group_dns_header_forms_map_to_the_gateway() {
        use crate::config::GroupDnsHeader as Form;
        use talaan_gateway::GroupDnsHeader as Gw;
        assert_eq!(gateway_group_dns_header(Form::Semicolon), Gw::Semicolon);
        assert_eq!(gateway_group_dns_header(Form::Json), Gw::Json);
        assert_eq!(gateway_group_dns_header(Form::Repeated), Gw::Repeated);
    }
}

#[cfg(all(test, feature = "raft"))]
mod peer_refusal_tests {
    use super::peer_refusal;

    #[test]
    fn a_certificate_refusal_does_not_blame_the_secret() {
        let certs = peer_refusal(2, "certs");
        assert!(!certs.contains("cluster secret"), "{certs}");
        assert!(certs.contains("certificate was not admitted"), "{certs}");
        let both = peer_refusal(2, "both");
        assert!(both.contains("certificate was not admitted"), "{both}");
        assert!(!both.contains("cluster secret"), "{both}");
        let secret = peer_refusal(2, "secret");
        assert!(secret.contains("refused the cluster secret"), "{secret}");
    }

    /// Accepts connections and records each request's head, answering 503 (not an answer yet).
    async fn recorder(
        listener: tokio::net::TcpListener,
        seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            seen.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = s
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await;
        }
    }

    /// The founder's existence probe sends the cluster secret in `secret` and `both` only. In `certs`
    /// the member certificate is the credential, so no request head carries the secret value.
    #[tokio::test]
    async fn certs_mode_probes_send_no_cluster_secret() {
        const SECRET: &str = "cluster-secret-that-must-not-leave-in-certs-mode";
        for (mode, sends) in [("certs", false), ("both", true)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = format!("http://{}", listener.local_addr().unwrap());
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            tokio::spawn(recorder(listener, seen.clone()));
            let member = |raft_url: &str| talaan_raft::Member {
                raft_url: raft_url.into(),
                ldap_url: String::new(),
                api_url: String::new(),
                spki: None,
            };
            let members = std::collections::BTreeMap::from([
                (1, member("http://127.0.0.1:1")),
                (2, member(&peer)),
            ]);
            // The probe's answer is irrelevant here; only what it sent matters.
            let _ = super::refuse_if_cluster_exists(
                &members,
                1,
                SECRET,
                None,
                None,
                mode,
                std::time::Duration::from_secs(1),
            )
            .await;
            let heads = seen.lock().unwrap().clone();
            assert!(!heads.is_empty(), "{mode}: no probe reached the recorder");
            let authorized = heads
                .iter()
                .any(|h| h.to_ascii_lowercase().contains("authorization:"));
            assert_eq!(
                authorized, sends,
                "{mode}: an Authorization header on a probe: {heads:?}"
            );
            assert!(
                !heads.iter().any(|h| h.contains(SECRET)) || sends,
                "{mode}: the secret value on a probe: {heads:?}"
            );
        }
    }
}
