//! Composition root: open the store, attach the enabled modules, start the listeners.

use crate::config::Config;
use std::net::SocketAddr;
use std::sync::Arc;
use talaan_core::{Directory, EntryStore, EventSink, NoObserver, Observer};
use talaan_store_redb::RedbStore;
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

/// Open the store, bootstrap the tree and start serving. Listeners run on spawned tasks.
pub async fn start(cfg: &Config) -> Result<Running, String> {
    let store: Arc<dyn EntryStore> = Arc::new(RedbStore::open(&store_path(cfg)).map_err(|e| e.0)?);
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

    #[cfg(feature = "webhooks")]
    if cfg.active("webhooks") && !cfg.webhooks.is_empty() {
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

    let admin_dn = cfg.admin_dn.clone().unwrap_or_default();
    let admin_pw = cfg.admin_password.clone().unwrap_or_default();
    let dir = Arc::new(
        Directory::new(store, sinks, &cfg.suffix, &admin_dn, &admin_pw)
            .map_err(|e| e.to_string())?
            .with_api_token(cfg.api_token.clone()),
    );
    dir.bootstrap(&cfg.suffix)
        .map_err(|e| format!("bootstrap: {e}"))?;

    let l = bind(&cfg.ldap.listen).await?;
    let ldap_addr = l.local_addr().map_err(|e| e.to_string())?;
    tokio::spawn(talaan_ldap::serve(l, dir.clone(), observer.clone()));

    #[allow(unused_mut)]
    let mut ldaps_addr = None;
    #[cfg(feature = "ldaps")]
    if let (Some(addr), Some(cert), Some(key)) = (
        &cfg.ldap.ldaps_listen,
        &cfg.ldap.tls_cert,
        &cfg.ldap.tls_key,
    ) {
        let acceptor = talaan_ldap::tls_acceptor(cert, key)?;
        let l = bind(addr).await?;
        ldaps_addr = Some(l.local_addr().map_err(|e| e.to_string())?);
        tokio::spawn(talaan_ldap::serve_tls(
            l,
            acceptor,
            dir.clone(),
            observer.clone(),
        ));
    }
    #[cfg(not(feature = "ldaps"))]
    if cfg.ldap.ldaps_listen.is_some() {
        return Err("ldaps_listen is set but this build has no `ldaps` feature".into());
    }

    #[cfg(feature = "http")]
    let http_addr = {
        use axum::{Router, http::StatusCode, routing::get};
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
        let h = bind(&cfg.http.listen).await?;
        let addr = h.local_addr().map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            if let Err(e) = axum::serve(h, app).await {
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
    tracing::info!(%ldap_addr, ?ldaps_addr, ?http_addr, suffix = %cfg.suffix, ?modules, "talaan started");
    Ok(Running {
        ldap_addr,
        ldaps_addr,
        http_addr,
        directory: dir,
    })
}
