//! Composition root: open the store, attach the enabled modules, start the listeners.

use crate::config::Config;
use std::net::SocketAddr;
use std::sync::Arc;
use talaan_core::{BindPolicy, Directory, EntryStore, EventSink, NoObserver, Observer};
use talaan_store_redb::{DEFAULT_INDEXED, RedbStore};
use tokio::net::TcpListener;

pub struct Running {
    pub ldap_addr: SocketAddr,
    pub ldaps_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    pub directory: Arc<Directory>,
}

async fn bind(addr: &str) -> Result<TcpListener, String> {
    TcpListener::bind(addr)
        .await
        .map_err(|e| format!("listen {addr}: {e}"))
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
    RedbStore::open_with(&store_path(cfg), &attrs).map_err(|e| e.0)
}

/// Open the store, bootstrap the tree and start serving. Listeners run on spawned tasks.
pub async fn start(cfg: &Config) -> Result<Running, String> {
    let store: Arc<dyn EntryStore> = Arc::new(open_store(cfg)?);
    // Mutated only when optional modules are compiled in.
    #[allow(unused_mut)]
    let mut sinks: Vec<Arc<dyn EventSink>> = vec![];
    #[allow(unused_mut)]
    let mut observer: Arc<dyn Observer> = Arc::new(NoObserver);

    #[cfg(feature = "metrics")]
    let metrics = cfg.active("metrics").then(|| {
        let m = Arc::new(talaan_metrics::Metrics::new());
        m.entries.set(store.count().unwrap_or(0) as i64);
        m.log_head.set(store.head().unwrap_or(0) as i64);
        m
    });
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
        let source = format!(
            "talaan://{}",
            std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into())
        );
        sinks.push(talaan_webhook::Webhooks::start(
            targets,
            source,
            observer.clone(),
        ));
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
    let sec = &cfg.security;
    let admin_dn = cfg.admin_dn.clone().unwrap_or_default();
    let admin_pw = cfg.admin_password.clone().unwrap_or_default();
    let mut dir = Directory::new(store, sinks, &cfg.suffix, &admin_dn, &admin_pw)
        .map_err(|e| e.to_string())?
        .with_api_token(cfg.api_token.clone())
        .with_observer(observer.clone())
        .with_suffixes(&cfg.additional_suffixes)
        .map_err(|e| format!("additional_suffixes: {e}"))?
        .with_acl(acl, cfg.access.keep_default_rules)
        .with_schema(cfg.schema.enforce)
        .with_bind_policy(BindPolicy {
            account_failures: sec.account_lockout_failures,
            account_lockout_ms: sec.account_lockout_seconds * 1000,
            ip_failures: sec.ip_lockout_failures,
            ip_lockout_ms: sec.ip_lockout_seconds * 1000,
            window_ms: sec.failure_window_seconds * 1000,
        })
        .with_rate_limit(cfg.limits.requests_per_second_per_ip, cfg.limits.burst)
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
    let dir = Arc::new(dir);
    if cfg.is_replica() {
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

    let opts = talaan_ldap::Options {
        require_tls_for_bind: sec.require_tls_for_bind,
        max_connections: cfg.limits.max_connections,
        max_connections_per_ip: cfg.limits.max_connections_per_ip,
        #[cfg(feature = "ldaps")]
        starttls: tls.clone(),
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
        let mut app = Router::new().route("/livez", get(|| async { "ok" })).route(
            "/readyz",
            get(move || {
                let d = d.clone();
                async move {
                    match d.store().head() {
                        Ok(_) => (StatusCode::OK, "ready".to_string()),
                        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
                    }
                }
            }),
        );
        #[cfg(feature = "metrics")]
        if let Some(m) = metrics {
            app = app.route(
                "/metrics",
                get(move || {
                    let m = m.clone();
                    async move {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                            )],
                            m.encode(),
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
            app = app.merge(talaan_gateway::router(
                dir.clone(),
                c,
                talaan_gateway::GatewayConfig {
                    trusted_proxies: trusted,
                },
            ));
        }
        // Tell the handlers who is calling (for lockout and rate limits); never from a header.
        let app = app.layer(axum::middleware::from_fn(
            |ConnectInfo(peer): ConnectInfo<SocketAddr>,
             mut req: axum::extract::Request,
             next: axum::middleware::Next| async move {
                req.extensions_mut().insert(talaan_core::Client {
                    ip: Some(peer.ip()),
                    tls: false,
                });
                next.run(req).await
            },
        ));
        let h = bind(&cfg.http.listen).await?;
        let addr = h.local_addr().map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            if let Err(e) =
                axum::serve(h, app.into_make_service_with_connect_info::<SocketAddr>()).await
            {
                tracing::error!(error = %e, "http server stopped");
            }
        });
        Some(addr)
    };
    #[cfg(not(feature = "http"))]
    let http_addr = None;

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
        directory: dir,
    })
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
