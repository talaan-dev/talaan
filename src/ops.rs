//! Operator commands: `config`, `backup`, `restore`.

use crate::config::{Config, MODULES};
use std::io::{BufRead, Write};
use std::path::Path;
use talaan_core::{AsOf, DirectoryEvent, EntryStore};

pub const EXAMPLE_CONFIG: &str = include_str!("../talaan.example.toml");

/// `monitoring metrics` -> `metrics`. Planned modules get a clear answer instead of a stub.
pub fn module_name(words: &[String]) -> Result<&'static str, String> {
    let w: Vec<String> = words
        .iter()
        .map(|s| s.to_lowercase())
        .filter(|s| s != "monitoring")
        .collect();
    let [one] = w.as_slice() else {
        return Err("name one module, e.g. `talaan config enable monitoring metrics`".into());
    };
    Ok(match one.as_str() {
        "metrics" | "prometheus" => "metrics",
        "otlp" | "oltp" | "otel" | "opentelemetry" => "otlp",
        "webhooks" | "webhook" => "webhooks",
        "api" => "api",
        "gateway" | "api-gateway" => "gateway",
        "scim" => "scim",
        "cluster" | "web" | "mcp" => {
            return Err(format!("`{one}` is planned but not available yet"));
        }
        other => {
            let names: Vec<&str> = MODULES.iter().map(|(n, _)| *n).collect();
            return Err(format!(
                "unknown module `{other}`; modules: {}",
                names.join(", ")
            ));
        }
    })
}

/// Switch a module in the config file, keeping its comments and layout.
pub fn set_module(path: &Path, name: &str, on: bool) -> Result<(), String> {
    let text = if path.exists() {
        std::fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?
    } else {
        String::new()
    };
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !doc.contains_table("modules") {
        doc["modules"] = toml_edit::table();
    }
    // Replace the value in place so a trailing comment on the line survives.
    match doc["modules"].get_mut(name).and_then(|i| i.as_value_mut()) {
        Some(v) => {
            let decor = v.decor().clone();
            *v = toml_edit::Value::from(on);
            *v.decor_mut() = decor;
        }
        None => doc["modules"][name] = toml_edit::value(on),
    }
    // Validate before writing, so a bad edit never replaces a good file.
    toml::from_str::<Config>(&doc.to_string())
        .map_err(|e| format!("resulting config is invalid: {e}"))?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, doc.to_string()).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("replacing {}: {e}", path.display()))
}

pub fn init_config(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    std::fs::write(path, EXAMPLE_CONFIG).map_err(|e| format!("writing {}: {e}", path.display()))
}

pub fn show(cfg: &Config) -> String {
    let mut out = format!(
        "suffix      {}\ndata_dir    {} (from {})\nldap        {}\nldaps       {}\nhttp        {}\napi_token   {}\nwebhooks    {} target(s)\nmodules:\n",
        cfg.suffix,
        cfg.data_dir.display(),
        cfg.data_dir_source,
        cfg.ldap.listen,
        cfg.ldap.ldaps_listen.as_deref().unwrap_or("off"),
        cfg.http.listen,
        if cfg.api_token.is_some() || cfg.api_token_file.is_some() {
            "set"
        } else {
            "not set"
        },
        cfg.webhooks.len(),
    );
    for (name, compiled) in MODULES {
        let state = match (cfg.module(name), compiled) {
            (true, true) => "enabled",
            (false, true) => "disabled",
            (true, false) => "enabled, but not compiled into this build",
            (false, false) => "not compiled into this build",
        };
        out.push_str(&format!("  {name:<10}{state}\n"));
    }
    out
}

/// A directory means "a new file in there": `talaan-<UTC time>.jsonl`, so scheduled backups
/// never collide and never need a shell to name the file.
pub fn resolve_output(path: &Path) -> std::path::PathBuf {
    if path.is_dir() {
        let ts: String = humantime::format_rfc3339_seconds(std::time::SystemTime::now())
            .to_string()
            .chars()
            .filter(|c| *c != '-' && *c != ':')
            .collect();
        path.join(format!("talaan-{ts}.jsonl"))
    } else {
        path.to_path_buf()
    }
}

/// Where a backup goes. A file is written as `<file>.part`, synced, then renamed into place, so an
/// interrupted or failed backup never leaves a short file under the real name; the `.part` is
/// removed on any error (Drop).
enum Output {
    Stdout(std::io::StdoutLock<'static>),
    File {
        w: std::io::BufWriter<std::fs::File>,
        part: std::path::PathBuf,
        path: std::path::PathBuf,
        done: bool,
    },
}

impl Output {
    fn open(path: &Path) -> Result<Output, String> {
        if path == Path::new("-") {
            return Ok(Output::Stdout(std::io::stdout().lock()));
        }
        if path.exists() {
            return Err(format!(
                "{} already exists: pick a new name or a directory",
                path.display()
            ));
        }
        let mut part = path.as_os_str().to_owned();
        part.push(".part");
        let part = std::path::PathBuf::from(part);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600); // holds password hashes
        let f = opts.open(&part).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "{} exists (an earlier backup was interrupted?): remove it, then retry",
                    part.display()
                )
            } else {
                format!("creating {}: {e}", part.display())
            }
        })?;
        Ok(Output::File {
            w: std::io::BufWriter::new(f),
            part,
            path: path.to_path_buf(),
            done: false,
        })
    }

    /// Flush, sync, then rename `<file>.part` to `<file>` (and sync the directory).
    fn finish(mut self) -> Result<(), String> {
        match &mut self {
            Output::Stdout(s) => s.flush().map_err(|e| e.to_string()),
            Output::File {
                w,
                part,
                path,
                done,
            } => {
                let ctx = |e: std::io::Error| format!("{}: {e}", part.display());
                w.flush().map_err(ctx)?;
                w.get_ref().sync_all().map_err(ctx)?;
                // Complete and synced from here on: whatever fails next, keep it (Drop won't delete).
                *done = true;
                let kept = |why: String| format!("{why}: the backup is kept in {}", part.display());
                // A hard link never replaces an existing file; then drop the .part name.
                match std::fs::hard_link(&*part, &*path) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&*part);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(kept(format!("{} appeared meanwhile", path.display())));
                    }
                    // A filesystem without hard links: rename, after checking (a small race).
                    Err(_) => {
                        if path.exists() {
                            return Err(kept(format!("{} appeared meanwhile", path.display())));
                        }
                        std::fs::rename(&*part, &*path)
                            .map_err(|e| kept(format!("renaming to {}: {e}", path.display())))?;
                    }
                }
                #[cfg(unix)]
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    // The rename itself survives a crash only once the directory is synced.
                    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
                }
                Ok(())
            }
        }
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Output::Stdout(s) => s.write(buf),
            Output::File { w, .. } => w.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Output::Stdout(s) => s.flush(),
            Output::File { w, .. } => w.flush(),
        }
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        // Not finished (an error, or the server went away): leave no half backup behind.
        if let Output::File {
            part, done: false, ..
        } = self
        {
            let _ = std::fs::remove_file(&*part);
        }
    }
}

/// Offline backup: read the log straight from the data directory (server stopped).
pub fn backup_offline(cfg: &Config, out: &Path) -> Result<u64, String> {
    let store = crate::server::open_store(cfg)
        .map_err(|e| format!("{e} (is the server running? use --url for an online backup)"))?;
    let mut w = Output::open(out)?;
    let (mut after, mut n) = (0, 0);
    loop {
        let page = store.events_after(after, 1000).map_err(|e| e.0)?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        for ev in &page {
            writeln!(
                w,
                "{}",
                serde_json::to_string(ev).map_err(|e| e.to_string())?
            )
            .map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    w.finish()?;
    Ok(n)
}

/// The HTTP client for `url`. Building it loads the system's CA certificates, and fails on a host
/// that has none (a minimal container): a plain `http://` URL needs none, so it is built without
/// them; for `https://` the error says what to install, instead of a panic (`Client::new()`).
#[cfg(feature = "api")]
pub fn http_client(url: &str) -> Result<reqwest::Client, String> {
    reqwest::Client::builder().build().or_else(|e| {
        if url.trim_start().to_ascii_lowercase().starts_with("http://") {
            reqwest::Client::builder()
                .tls_certs_only([])
                .build()
                .map_err(|e| format!("{url}: {e}"))
        } else {
            Err(format!(
                "{url}: no CA certificates found on this host ({e}): install ca-certificates, \
                 or point SSL_CERT_FILE at a CA bundle"
            ))
        }
    })
}

/// Online backup through `/api/v1/backup` with a token or a login.
#[cfg(feature = "api")]
pub async fn backup_online(url: &str, auth: Auth, out: &Path) -> Result<u64, String> {
    let client = http_client(url)?;
    let mut w = Output::open(out)?;
    let (mut after, mut n) = (0u64, 0u64);
    loop {
        let req = client
            .get(format!("{}/api/v1/backup", url.trim_end_matches('/')))
            .query(&[("after", after), ("limit", 1000)]);
        let req = match &auth {
            Auth::Token(t) => req.bearer_auth(t),
            Auth::Login(u, p) => req.basic_auth(u, Some(p)),
        };
        let resp = req.send().await.map_err(|e| format!("{url}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "{url}: {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            ));
        }
        let page: Vec<DirectoryEvent> = resp.json().await.map_err(|e| e.to_string())?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        for ev in &page {
            writeln!(
                w,
                "{}",
                serde_json::to_string(ev).map_err(|e| e.to_string())?
            )
            .map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    w.finish()?;
    Ok(n)
}

pub enum Auth {
    Token(String),
    Login(String, String),
}

/// Rebuild an empty data directory from a backup, optionally only up to a point in time.
pub fn restore(cfg: &Config, file: &Path, until: Option<&str>) -> Result<(u64, u64), String> {
    if cfg.cluster.is_some() {
        return Err(
            "restoring into a cluster is not supported yet: restore into a single server \
             (remove [cluster]), then start a new cluster from it with --seed-from \
             (Kubernetes: cluster.seedFrom); see \"Replication\" in the docs"
                .into(),
        );
    }
    let until = until
        .map(|u| {
            AsOf::parse(u)
                .ok_or_else(|| "--until must be a sequence number or RFC 3339 time".to_string())
        })
        .transpose()?;
    let store = crate::server::open_store(cfg)?;
    if store.head().map_err(|e| e.0)? != 0 {
        return Err(format!(
            "{} is not empty; restore into a fresh data_dir",
            cfg.data_dir.display()
        ));
    }
    let f = std::fs::File::open(file).map_err(|e| format!("opening {}: {e}", file.display()))?;
    let mut n = 0;
    let mut dropped = 0;
    for (i, line) in std::io::BufReader::new(f).lines().enumerate() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let mut ev: DirectoryEvent = serde_json::from_str(&line)
            .map_err(|e| format!("{}:{}: {e}", file.display(), i + 1))?;
        let past = match until {
            Some(AsOf::Seq(s)) => ev.seq > s,
            Some(AsOf::TimeMs(t)) => ev.at_ms > t,
            None => false,
        };
        if past {
            break;
        }
        // Values under a protected attribute's numeric OID, written by Talaan 0.5.3 or earlier
        // (the server refuses them now): not stored again.
        dropped += talaan_core::drop_protected_oids(&mut ev);
        store.import(&ev).map_err(|e| e.0)?;
        n += 1;
    }
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "restore: dropped {dropped} attributes stored under a protected attribute's numeric OID \
             (e.g. 2.5.4.35 for userPassword, written by Talaan 0.5.3 or earlier); see \
             \"Upgrading to 0.6.0\" in the docs: treat any such userPassword value as disclosed"
        );
    }
    Ok((n, store.head().map_err(|e| e.0)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_into_a_directory_gets_a_timestamped_name() {
        let dir = tempfile::tempdir().unwrap();
        let p = resolve_output(dir.path());
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(p.starts_with(dir.path()));
        assert!(
            name.starts_with("talaan-2") && name.ends_with("Z.jsonl") && !name.contains(':'),
            "{name}"
        );
        assert_eq!(resolve_output(Path::new("x.jsonl")), Path::new("x.jsonl"));
    }

    #[test]
    fn module_words() {
        let w = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(module_name(&w("monitoring metrics")).unwrap(), "metrics");
        assert_eq!(module_name(&w("monitoring oltp")).unwrap(), "otlp");
        assert_eq!(module_name(&w("api")).unwrap(), "api");
        assert!(module_name(&w("mcp")).unwrap_err().contains("planned"));
        assert!(module_name(&w("monitoring")).is_err());
    }

    #[test]
    fn set_module_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("talaan.toml");
        std::fs::write(
            &p,
            "# my notes\nsuffix = \"dc=x\"\n[modules]\notlp = false # traces\n",
        )
        .unwrap();
        set_module(&p, "scim", false).unwrap();
        set_module(&p, "otlp", true).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("# my notes"));
        assert!(text.contains("otlp = true # traces"), "{text}");
        let c: Config = toml::from_str(&text).unwrap();
        assert!(!c.modules.scim && c.modules.otlp && c.modules.api);
    }

    #[test]
    fn compact_past_the_last_event_keeps_later_events_in_time_travel() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let ev = |seq: u64, uid: &str| {
            let dn = format!("uid={uid},dc=example,dc=org");
            DirectoryEvent {
                seq,
                at_ms: seq,
                actor: "cn=admin,dc=example,dc=org".into(),
                kind: talaan_core::EventKind::Added,
                entry: Some(talaan_core::Entry::new(&dn).with("uid", &[uid])),
                dn,
                from: None,
            }
        };
        {
            let s = talaan_store_redb::RedbStore::open(&crate::server::store_path(&cfg)).unwrap();
            s.import(&ev(1, "a")).unwrap();
            s.import(&ev(2, "b")).unwrap();
        }
        // Head is 2: the cutoff is capped at 3, not 102.
        let (_, cutoff, clamped) = compact(&cfg, "102").unwrap();
        assert_eq!((cutoff, clamped), (3, true));
        let s = crate::server::open_store(&cfg).unwrap();
        // Written after the compaction, below the old requested cutoff.
        s.import(&ev(3, "c")).unwrap();
        s.import(&ev(4, "d")).unwrap();
        assert_eq!(s.compacted_before().unwrap(), 3);
        let at3: Vec<String> = s.entries_at(3).unwrap().into_iter().map(|e| e.dn).collect();
        assert!(
            at3.contains(&"uid=c,dc=example,dc=org".to_string()),
            "{at3:?}"
        );
    }
}

/// Cluster compaction is off in this release. The leader's path (`talaan compact` on a member, and
/// `POST /raft/compact`) is compiled but not reachable; the store change it needs comes in a later release.
/// Re-enabling it means setting this to true, wiring the compactor in `server::start_with` (already gated on
/// this const), restoring the certificate-listener text in `raft_certs::membership_guard`, and removing the
/// `#[ignore]` on the cluster compaction tests in `tests/raft_certs.rs`.
pub const CLUSTER_COMPACTION: bool = false;

/// The refusal for compacting a cluster member (the CLI, `POST /raft/compact`, and the library).
pub const CLUSTER_COMPACTION_REFUSED: &str = "cluster compaction is not available in this release; \
    compact a standalone server offline, or wait for a later release";

/// Remove history before a point (`talaan compact`). Irreversible: take a backup first.
/// `before` is a sequence number, or an RFC 3339 time (history at or before it goes).
/// Returns (events removed, cutoff used, whether the cutoff was clamped to head + 1).
pub fn compact(cfg: &Config, before: &str) -> Result<(u64, u64, bool), String> {
    if cfg.cluster.is_some() {
        // Members must hold identical logs; compacting one alone would break that, and a
        // compacted store can no longer seed a cluster (seeding needs a gapless log).
        return Err(CLUSTER_COMPACTION_REFUSED.into());
    }
    let store =
        crate::server::open_store(cfg).map_err(|e| format!("{e} (stop the server first)"))?;
    let cutoff = match AsOf::parse(before) {
        Some(AsOf::Seq(s)) => s,
        Some(AsOf::TimeMs(t)) => store.seq_at_time(t).map_err(|e| e.0)? + 1,
        None => return Err("--before must be a sequence number or RFC 3339 time".into()),
    };
    // The store clamps a cut above head + 1 to head + 1 itself. The cap here makes the reported cut the
    // one made, so `clamped` can say so. The time path is already at most head + 1 (seq_at_time <= head).
    let limit = store.head().map_err(|e| e.0)? + 1;
    let clamped = cutoff > limit;
    let cutoff = cutoff.min(limit);
    let removed = store.compact(cutoff).map_err(|e| e.0)?;
    Ok((removed, cutoff, clamped))
}

/// What one `POST /raft/compact` answered (`scanned`, `done`, and the cut as the leader resolved it).
#[cfg(feature = "raft")]
#[derive(Debug, serde::Deserialize)]
pub struct CompactReply {
    pub scanned: u64,
    pub done: bool,
    pub before: u64,
}

/// Why a window did not run. `Retry` is transient (a deferral, a timeout, a leader change). `Gate` is
/// the version gate or a member without a compactor: false only until the first release poll after a
/// start or join, so it is retried for a bounded time. `Fatal` is not retried.
#[cfg(feature = "raft")]
#[derive(Debug)]
pub enum WindowError {
    Retry(String),
    Gate(String),
    Fatal(String),
}

#[cfg(feature = "raft")]
impl WindowError {
    pub fn message(&self) -> &str {
        match self {
            WindowError::Retry(m) | WindowError::Gate(m) | WindowError::Fatal(m) => m,
        }
    }
}

/// One compaction window, sent to the member at `base` with the cluster secret. A 409 follows the
/// leader once, and only to a configured member.
#[cfg(feature = "raft")]
pub async fn compact_window(
    base: &str,
    secret: &str,
    ca: Option<&[u8]>,
    before: &serde_json::Value,
    members: &[String],
) -> Result<CompactReply, WindowError> {
    use reqwest::StatusCode;
    use talaan_raft::MemberError;
    let client = talaan_raft::http::client_builder(ca)
        .and_then(|b| {
            b.timeout(std::time::Duration::from_secs(60))
                .build()
                .map_err(|e| e.to_string())
        })
        .map_err(WindowError::Fatal)?;
    let start = base.trim_end_matches('/').to_string();
    let mut base = start.clone();
    for first in [true, false] {
        let mut req = client
            .post(format!("{base}/raft/compact"))
            .json(&serde_json::json!({ "before": before }));
        if !secret.is_empty() {
            req = req.bearer_auth(secret);
        }
        let r = req
            .send()
            .await
            .map_err(|e| WindowError::Retry(format!("{base}: {e}")))?;
        let status = r.status();
        if status.is_success() {
            return r
                .json()
                .await
                .map_err(|e| WindowError::Fatal(format!("{base}: {e}")));
        }
        let text = r.text().await.unwrap_or_default();
        match serde_json::from_str::<MemberError>(&text) {
            Ok(MemberError::NotLeader(Some(m))) if first && status == StatusCode::CONFLICT => {
                base = follow_hint(&client, &base, &start, secret, &m.raft_url, members)
                    .await
                    .map_err(WindowError::Fatal)?;
            }
            Ok(MemberError::NotLeader(_)) => {
                return Err(WindowError::Retry(format!(
                    "{base}: not the leader and no leader to follow yet"
                )));
            }
            // The server answers 422 only for the version gate and a member without a compactor.
            Ok(MemberError::Refused(m)) if status == StatusCode::UNPROCESSABLE_ENTITY => {
                return Err(WindowError::Gate(format!("{status}: {m}")));
            }
            Ok(MemberError::Refused(m)) if status == StatusCode::SERVICE_UNAVAILABLE => {
                return Err(WindowError::Retry(format!("{status}: {m}")));
            }
            Err(_) if status == StatusCode::UNAUTHORIZED => {
                return Err(WindowError::Fatal(format!(
                    "{base}: the cluster secret was refused"
                )));
            }
            Err(_) if status == StatusCode::SERVICE_UNAVAILABLE => {
                return Err(WindowError::Retry(format!("{base}: {status} {text}")));
            }
            _ => return Err(WindowError::Fatal(format!("{base}: {status} {text}"))),
        }
    }
    Err(WindowError::Retry(
        "the leader changed again; retrying".into(),
    ))
}

/// How `run_windows` retries: transient failures up to `tries` times (backoff to `transient_cap`), and
/// gate refusals until `gate_budget` is spent in total (backoff `gate_first`, doubling to `gate_cap`).
/// A reply that reached the cut but whose snapshot is not written yet (`done: false`, `scanned` at the
/// cut) is not a window: it is waited for until `wait_budget` is spent in total, `wait_pause` apart.
#[cfg(feature = "raft")]
pub struct Pace {
    pub tries: u32,
    pub transient_cap: std::time::Duration,
    pub gate_budget: std::time::Duration,
    pub gate_first: std::time::Duration,
    pub gate_cap: std::time::Duration,
    pub wait_budget: std::time::Duration,
    pub wait_pause: std::time::Duration,
}

#[cfg(feature = "raft")]
impl Pace {
    /// The CLI's pacing: 10 transient tries (1 s to 16 s), 30 s of gate retries (2 s to 5 s), and 30 min
    /// for a cut's snapshot to be written (1 s between calls; each call also waits up to 10 s server-side).
    pub fn cli() -> Pace {
        use std::time::Duration;
        Pace {
            tries: 10,
            transient_cap: Duration::from_secs(16),
            gate_budget: Duration::from_secs(30),
            gate_first: Duration::from_secs(2),
            gate_cap: Duration::from_secs(5),
            wait_budget: Duration::from_secs(30 * 60),
            wait_pause: Duration::from_secs(1),
        }
    }
}

/// Runs compaction windows toward the cut until the leader reports done, and returns the cut it made.
/// `window` sends one window toward `cut` (the CLI passes `compact_window`). `requested` is the sequence
/// the operator asked for, when it was one; `progress` gets each line to print.
#[cfg(feature = "raft")]
pub async fn run_windows<F, Fut>(
    mut cut: serde_json::Value,
    requested: Option<u64>,
    pace: &Pace,
    mut window: F,
    mut progress: impl FnMut(String),
    mut retry_note: impl FnMut(String),
) -> Result<u64, String>
where
    F: FnMut(serde_json::Value) -> Fut,
    Fut: std::future::Future<Output = Result<CompactReply, WindowError>>,
{
    use std::time::Duration;
    let (mut tries, mut wait) = (0u32, Duration::from_secs(1));
    let (mut gate_spent, mut gate_wait) = (Duration::ZERO, pace.gate_first);
    let (mut waited, mut answered) = (Duration::ZERO, false);
    let mut windows = 0u64;
    loop {
        let started = std::time::Instant::now();
        match window(cut.clone()).await {
            Ok(r) => {
                // The first answer names the cut the leader made (clamped to head + 1); later windows
                // run toward that same cut, so the cut does not drift.
                if !answered && requested.is_some_and(|q| q > r.before) {
                    progress(format!(
                        "--before is beyond the last event: cut at seq {} (one past the last event) instead",
                        r.before
                    ));
                }
                answered = true;
                cut = serde_json::json!(r.before);
                (tries, wait) = (0, Duration::from_secs(1));
                if r.done {
                    progress(format!(
                        "compacted: history before seq {} is cut on the cluster (scanned to {})",
                        r.before, r.scanned
                    ));
                    return Ok(r.before);
                }
                // Reached the cut, snapshot not written yet: the cut itself is complete, so this is not
                // a window and does not count against the cap.
                if r.scanned >= r.before {
                    progress(format!(
                        "waiting for the cut's snapshot to be written (scanned {} of {})",
                        r.scanned, r.before
                    ));
                    tokio::time::sleep(pace.wait_pause).await;
                    waited += started.elapsed();
                    if waited >= pace.wait_budget {
                        return Err(format!(
                            "the cut at seq {} is complete on the cluster, but its snapshot is still not written after {} s; \
                             only the snapshot is pending. Run the same command again to finish it",
                            r.before,
                            pace.wait_budget.as_secs()
                        ));
                    }
                    continue;
                }
                windows += 1;
                // A cut of n sequences takes ceil(n / window) windows; allow some slack, then stop.
                let cap = r.before.div_ceil(talaan_raft::COMPACT_WINDOW) + 10;
                if windows >= cap {
                    return Err(format!(
                        "not done after {windows} windows toward seq {}; the leader may be cutting slower than expected",
                        r.before
                    ));
                }
                progress(format!(
                    "window done: scanned to seq {} of {}",
                    r.scanned, r.before
                ));
            }
            Err(WindowError::Retry(e)) if tries < pace.tries => {
                tries += 1;
                retry_note(format!(
                    "talaan: {e}; retrying in {}s ({tries}/{})",
                    wait.as_secs(),
                    pace.tries
                ));
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(pace.transient_cap);
            }
            Err(WindowError::Gate(e)) if gate_spent < pace.gate_budget => {
                let w = gate_wait.min(pace.gate_budget - gate_spent);
                retry_note(format!(
                    "talaan: {e}; retrying in {:.0}s (the version gate or a compactor clears after the first release poll)",
                    w.as_secs_f64()
                ));
                tokio::time::sleep(w).await;
                gate_spent += w;
                gate_wait = (gate_wait * 2).min(pace.gate_cap);
            }
            Err(WindowError::Gate(e)) => {
                return Err(format!(
                    "{e}; if every member runs this release, wait a few seconds and run it again"
                ));
            }
            Err(e) => return Err(e.message().to_string()),
        }
    }
}

#[cfg(all(test, feature = "raft"))]
mod window_loop_tests {
    use super::{CompactReply, Pace, WindowError, run_windows};
    use std::time::{Duration, Instant};

    fn fast() -> Pace {
        Pace {
            tries: 3,
            transient_cap: Duration::from_millis(40),
            gate_budget: Duration::from_millis(300),
            gate_first: Duration::from_millis(20),
            gate_cap: Duration::from_millis(60),
            wait_budget: Duration::from_millis(300),
            wait_pause: Duration::from_millis(2),
        }
    }

    fn done_at(
        cut: &serde_json::Value,
        scanned: u64,
        done: bool,
    ) -> Result<CompactReply, WindowError> {
        Ok(CompactReply {
            scanned,
            done,
            before: cut.as_u64().unwrap(),
        })
    }

    #[tokio::test]
    async fn the_gate_is_retried_for_its_budget_then_fails_with_the_hint() {
        let calls = std::cell::Cell::new(0u32);
        let t0 = Instant::now();
        let err = run_windows(
            serde_json::json!(5),
            Some(5),
            &fast(),
            |_| {
                calls.set(calls.get() + 1);
                async { Err::<CompactReply, _>(WindowError::Gate("422: version gate".into())) }
            },
            |_| {},
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("wait a few seconds and run it again"), "{err}");
        // Bounded by the budget (plus one step), not retried for the transient tries.
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "{:?}",
            t0.elapsed()
        );
        assert!(
            calls.get() >= 3 && calls.get() <= 12,
            "{} calls",
            calls.get()
        );
    }

    #[tokio::test]
    async fn waiting_for_a_cut_snapshot_is_not_counted_against_the_window_cap() {
        // A cut of 5 allows 1 + 10 counted windows; 40 waiting replies at the cut must not stop the run.
        let calls = std::cell::Cell::new(0u32);
        let pace = Pace {
            wait_budget: Duration::from_secs(10),
            ..fast()
        };
        let made = run_windows(
            serde_json::json!(5),
            Some(5),
            &pace,
            |cut| {
                let n = calls.get();
                calls.set(n + 1);
                async move {
                    match n {
                        0 => done_at(&cut, 3, false),
                        1..=40 => done_at(&cut, 5, false),
                        _ => done_at(&cut, 5, true),
                    }
                }
            },
            |_| {},
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(made, 5);
        assert_eq!(calls.get(), 42);
    }

    #[tokio::test]
    async fn the_snapshot_wait_is_bounded_and_says_to_run_again() {
        let calls = std::cell::Cell::new(0u32);
        let lines = std::cell::RefCell::new(Vec::new());
        let t0 = Instant::now();
        let err = run_windows(
            serde_json::json!(5),
            Some(5),
            &fast(),
            |cut| {
                calls.set(calls.get() + 1);
                async move { done_at(&cut, 5, false) }
            },
            |l| lines.borrow_mut().push(l),
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("complete on the cluster"), "{err}");
        assert!(err.contains("only the snapshot is pending"), "{err}");
        assert!(err.contains("Run the same command again"), "{err}");
        assert!(
            t0.elapsed() >= Duration::from_millis(300),
            "{:?}",
            t0.elapsed()
        );
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        assert!(calls.get() > 10, "{} calls", calls.get());
        assert!(
            lines.borrow().iter().any(
                |l| l.contains("waiting for the cut's snapshot to be written (scanned 5 of 5)")
            )
        );
    }

    #[tokio::test]
    async fn counted_windows_still_stop_at_the_cap() {
        // Cut 1: cap is 1 + 10 counted windows; scanned never moves, so none is a waiting reply.
        let calls = std::cell::Cell::new(0u32);
        let err = run_windows(
            serde_json::json!(1),
            Some(1),
            &fast(),
            |cut| {
                calls.set(calls.get() + 1);
                async move { done_at(&cut, 0, false) }
            },
            |_| {},
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(err.contains("not done after 11 windows"), "{err}");
        assert_eq!(calls.get(), 11);
    }

    #[tokio::test]
    async fn a_gate_that_clears_lets_the_run_finish() {
        let calls = std::cell::Cell::new(0u32);
        let done = run_windows(
            serde_json::json!(5),
            Some(5),
            &fast(),
            |cut| {
                let n = calls.get();
                calls.set(n + 1);
                async move {
                    if n < 2 {
                        Err(WindowError::Gate("422: version gate".into()))
                    } else {
                        Ok(CompactReply {
                            scanned: 5,
                            done: true,
                            before: cut.as_u64().unwrap(),
                        })
                    }
                }
            },
            |_| {},
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(done, 5);
    }
}

/// Saved login for `talaan login` (file mode 0600).
#[derive(serde::Serialize, serde::Deserialize, Default, Debug, PartialEq)]
pub struct SavedLogin {
    pub url: String,
    pub token: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
}

pub fn credentials_path() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::Path::new(&h).join(".config")))
        .unwrap_or_else(|| ".".into());
    base.join("talaan").join("credentials.toml")
}

pub fn save_login(path: &Path, login: &SavedLogin) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text = toml::to_string(login).map_err(|e| e.to_string())?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

pub fn load_login(path: &Path) -> Option<SavedLogin> {
    toml::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

impl SavedLogin {
    pub fn auth(&self) -> Option<Auth> {
        match (&self.token, &self.user, &self.password) {
            (Some(t), _, _) => Some(Auth::Token(t.clone())),
            (None, Some(u), Some(p)) => Some(Auth::Login(u.clone(), p.clone())),
            _ => None,
        }
    }
}

/// Check a login against a server: any authenticated read of the API.
#[cfg(feature = "api")]
pub async fn check_login(url: &str, auth: &Auth) -> Result<(), String> {
    let req = http_client(url)?
        .get(format!("{}/api/v1/events", url.trim_end_matches('/')))
        .query(&[("limit", 1)]);
    let req = match auth {
        Auth::Token(t) => req.bearer_auth(t),
        Auth::Login(u, p) => req.basic_auth(u, Some(p)),
    };
    let r = req.send().await.map_err(|e| format!("{url}: {e}"))?;
    match r.status().as_u16() {
        200 => Ok(()),
        401 => Err("the server refused these credentials".into()),
        403 => Err(
            "logged in, but this account may not read the change log (an admin login is needed)"
                .into(),
        ),
        s => Err(format!("{url}: HTTP {s}")),
    }
}

#[cfg(test)]
mod login_tests {

    /// A backup from 0.5.3 or earlier may carry a value under userPassword's
    /// OID; restoring it doesn't store that value again (the rest of the entry is kept).
    #[test]
    fn restore_drops_values_under_protected_oids() {
        use talaan_core::{DirectoryEvent, Entry, EntryStore, EventKind};
        let tmp = tempfile::tempdir().unwrap();
        let mut e = Entry::new("uid=ora,dc=example,dc=org")
            .with("objectClass", &["inetOrgPerson"])
            .with("uid", &["ora"])
            .with("cn", &["Ora"])
            .with("sn", &["O"])
            .with("2.5.4.35", &["clear-text"]);
        e.set("pwdReset", vec!["TRUE".into()]);
        let ev = DirectoryEvent {
            seq: 1,
            at_ms: 1,
            actor: "cn=admin,dc=example,dc=org".into(),
            dn: "uid=ora,dc=example,dc=org".into(),
            kind: EventKind::Added,
            entry: Some(e),
            from: None,
        };
        let backup = tmp.path().join("b.jsonl");
        std::fs::write(
            &backup,
            format!("{}\n", serde_json::to_string(&ev).unwrap()),
        )
        .unwrap();
        let cfg = crate::config::Config {
            data_dir: tmp.path().join("data"),
            ..Default::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let (n, head) = super::restore(&cfg, &backup, None).unwrap();
        assert_eq!((n, head), (1, 1));
        let store = crate::server::open_store(&cfg).unwrap();
        let got = store.get("uid=ora,dc=example,dc=org").unwrap().unwrap();
        assert!(got.get("2.5.4.35").is_none(), "the OID value is dropped");
        assert_eq!(got.first("cn"), Some("Ora"));
        assert_eq!(got.first("pwdReset"), Some("TRUE"), "by name it's kept");
    }

    #[test]
    fn compact_and_restore_refuse_a_cluster_member_and_name_the_way_out() {
        let c = crate::config::Config {
            cluster: Some(toml::from_str("id = 1").unwrap()),
            ..Default::default()
        };
        let e = super::compact(&c, "1").unwrap_err();
        assert!(e.contains("not available in this release"), "{e}");
        let e = super::restore(&c, std::path::Path::new("/nonexistent"), None).unwrap_err();
        assert!(
            e.contains("single server") && e.contains("--seed-from"),
            "{e}"
        );
    }

    use super::*;

    #[test]
    fn saved_login_round_trip_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("talaan/credentials.toml");
        let l = SavedLogin {
            url: "http://t:8080".into(),
            token: Some("x".repeat(32)),
            ..Default::default()
        };
        save_login(&p, &l).unwrap();
        assert_eq!(load_login(&p).unwrap(), l);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(matches!(l.auth(), Some(Auth::Token(_))));
    }
}

/// The base URL of a leader named by a NotLeader redirect, checked for scheme and normalized. The cluster
/// secret goes to it next, so a redirect from an https member to a plain-HTTP one is refused (a cluster
/// configured on http:// keeps working). Whether it is a cluster member is decided by `follow_hint`.
#[cfg(feature = "raft")]
fn leader_base(from: &str, raft_url: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raft_url)
        .map_err(|e| format!("the leader redirect {raft_url:?} is not a URL: {e}"))?;
    // Url::parse lowercases the scheme, so `HTTPS://` counts as https.
    let tls_before = reqwest::Url::parse(from).is_ok_and(|u| u.scheme() == "https");
    if !matches!(url.scheme(), "https" | "http") {
        return Err(format!(
            "refusing to follow the leader redirect to {raft_url}: not an http(s) URL"
        ));
    }
    if tls_before && url.scheme() != "https" {
        return Err(format!(
            "refusing to follow the leader redirect to {raft_url}: it drops https, and the cluster secret would be sent to it"
        ));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// The raft URLs in the membership a member reports on `/raft/status`, normalized. `None` when it
/// cannot be read.
#[cfg(feature = "raft")]
async fn committed_raft_urls(
    client: &reqwest::Client,
    base: &str,
    secret: &str,
) -> Option<Vec<String>> {
    let mut req = client.get(format!("{}/raft/status", base.trim_end_matches('/')));
    if !secret.is_empty() {
        req = req.bearer_auth(secret);
    }
    let st: talaan_raft::Status = req.send().await.ok()?.json().await.ok()?;
    Some(
        st.members
            .values()
            .filter_map(|m| leader_base(base, &m.raft_url).ok())
            .collect(),
    )
}

/// The base to follow a 409 hint to, one hop only. The hint is followed when it is one of `members`
/// (the configured raft URLs plus this member's own), or else when the committed membership reported
/// by the member we started from lists it. Anything else is refused before it is contacted.
#[cfg(feature = "raft")]
async fn follow_hint(
    client: &reqwest::Client,
    current: &str,
    start: &str,
    secret: &str,
    hint: &str,
    members: &[String],
) -> Result<String, String> {
    let url = leader_base(current, hint)?;
    let listed = |set: &[String]| {
        set.iter()
            .any(|m| leader_base(current, m).is_ok_and(|n| n == url))
    };
    if listed(members) {
        return Ok(url);
    }
    let committed = committed_raft_urls(client, start, secret)
        .await
        .unwrap_or_default();
    if listed(&committed) {
        return Ok(url);
    }
    Err(format!(
        "refusing to follow the leader hint {hint}: it is neither a configured nor a committed cluster member's raft_url"
    ))
}

/// Call a member's `/raft/*` route with the cluster secret (none when `secret` is empty). A membership
/// change sent to a follower is answered 409 with the leader; follow it once, never from https to http.
#[cfg(feature = "raft")]
pub async fn cluster_call(
    base: &str,
    secret: &str,
    ca: Option<&[u8]>,
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    members: &[String],
) -> Result<talaan_raft::Status, String> {
    use talaan_raft::MemberError;
    // Adding a member waits while it copies the directory.
    let client = talaan_raft::http::client_builder(ca)?
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    let start = base.trim_end_matches('/').to_string();
    let mut base = start.clone();
    for first in [true, false] {
        let mut req = client.request(method.clone(), format!("{base}{path}"));
        if !secret.is_empty() {
            req = req.bearer_auth(secret);
        }
        if let Some(b) = &body {
            req = req.json(b);
        }
        let r = req.send().await.map_err(|e| format!("{base}: {e}"))?;
        let status = r.status();
        if status.is_success() {
            return r.json().await.map_err(|e| format!("{base}: {e}"));
        }
        let text = r.text().await.unwrap_or_default();
        match serde_json::from_str::<MemberError>(&text) {
            Ok(MemberError::NotLeader(Some(m)))
                if first && status == reqwest::StatusCode::CONFLICT =>
            {
                base = follow_hint(&client, &base, &start, secret, &m.raft_url, members).await?;
            }
            Ok(e) => return Err(format!("{status}: {e}")),
            Err(_) if status == reqwest::StatusCode::UNAUTHORIZED => {
                return Err(format!("{base}: the cluster secret was refused"));
            }
            Err(_) => return Err(format!("{base}: {status} {text}")),
        }
    }
    Err("the leader changed while asking; try again".into())
}

#[cfg(all(test, feature = "raft"))]
mod leader_redirect_tests {
    use super::leader_base;

    #[test]
    fn a_leader_redirect_never_drops_https() {
        let from = "https://m1.example:7946";
        assert_eq!(
            leader_base(from, "https://m2.example:7946/").unwrap(),
            "https://m2.example:7946"
        );
        let plain = leader_base(from, "http://m2.example:7946").unwrap_err();
        assert!(plain.contains("drops https"), "{plain}");
        // A cluster configured on http:// keeps following its leader.
        assert_eq!(
            leader_base("http://t1:8080", "http://t2:8080").unwrap(),
            "http://t2:8080"
        );
        let upper = leader_base("HTTPS://m1.example:7946", "http://m2.example:7946").unwrap_err();
        assert!(upper.contains("drops https"), "{upper}");
        assert!(leader_base(from, "not a url").is_err());
        assert!(leader_base("http://t1:8080", "ftp://t2:8080").is_err());
    }
}

#[cfg(test)]
mod output_tests {
    use super::*;

    #[test]
    fn a_backup_file_appears_only_when_complete() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("b.jsonl");
        let part = dir.path().join("b.jsonl.part");
        // Finished: the file, no .part.
        let mut w = Output::open(&out).unwrap();
        writeln!(w, "{{}}").unwrap();
        assert!(part.exists() && !out.exists(), "written as .part first");
        w.finish().unwrap();
        assert!(out.exists() && !part.exists());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "{}\n");
        // An existing file is never overwritten.
        let e = Output::open(&out).err().unwrap();
        assert!(e.contains("already exists"), "{e}");
        // An error midway (dropped unfinished): neither the file nor a .part is left.
        let out2 = dir.path().join("c.jsonl");
        {
            let mut w = Output::open(&out2).unwrap();
            writeln!(w, "partial").unwrap();
        }
        assert!(!out2.exists() && !dir.path().join("c.jsonl.part").exists());
        // The target appears while the backup runs: the finished backup is kept as .part, the
        // other file untouched (Drop used to delete it).
        let out3 = dir.path().join("e.jsonl");
        let part3 = dir.path().join("e.jsonl.part");
        let mut w = Output::open(&out3).unwrap();
        writeln!(w, "kept").unwrap();
        std::fs::write(&out3, "someone else's").unwrap();
        let e = w.finish().unwrap_err();
        assert!(
            e.contains("appeared meanwhile") && e.contains("kept in"),
            "{e}"
        );
        assert_eq!(std::fs::read_to_string(&part3).unwrap(), "kept\n");
        assert_eq!(std::fs::read_to_string(&out3).unwrap(), "someone else's");
        // A stale .part (a killed run): a clear error naming it, not a silent overwrite.
        std::fs::write(dir.path().join("d.jsonl.part"), "old").unwrap();
        let e = Output::open(&dir.path().join("d.jsonl")).err().unwrap();
        assert!(e.contains("d.jsonl.part exists"), "{e}");
    }

    #[test]
    fn compact_cutoff_is_clamped_only_above_head_plus_one() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        // Empty store (head 0): the cutoff is 1, nothing is removed, and 1 is not a clamp.
        assert_eq!(compact(&cfg, "1").unwrap(), (0, 1, false));
        assert_eq!(compact(&cfg, "5").unwrap(), (0, 1, true));
        let ev = |seq: u64, uid: &str| {
            let dn = format!("uid={uid},dc=example,dc=org");
            DirectoryEvent {
                seq,
                at_ms: seq,
                actor: "cn=admin,dc=example,dc=org".into(),
                kind: talaan_core::EventKind::Added,
                entry: Some(talaan_core::Entry::new(&dn).with("uid", &[uid])),
                dn,
                from: None,
            }
        };
        {
            let s = crate::server::open_store(&cfg).unwrap();
            s.import(&ev(1, "a")).unwrap();
            s.import(&ev(2, "b")).unwrap();
        }
        // Head is 2: exactly head + 1 is in range and not reported as clamped.
        assert_eq!(compact(&cfg, "3").unwrap(), (0, 3, false));
    }
}
