use clap::{Args, Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use talaan::{config, ops, server};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

// glibc malloc keeps freed Argon2 blocks (19 MiB each) and per-search buffers in per-thread
// arenas, so RSS ratchets up under load; mimalloc hands memory back to the OS.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Talaan: a lightweight LDAPv3 directory with a full change history.
#[derive(Parser)]
#[command(version, propagate_version = true)]
struct Cli {
    /// TOML config file (default: ./talaan.toml if present). TALAAN_* variables override it.
    #[arg(short, long, env = "TALAAN_CONFIG", global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (the default).
    Serve(ServeArgs),
    /// Create, inspect or change the config file.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Write the event log to a file (JSON Lines, includes password hashes).
    Backup(BackupArgs),
    /// Rebuild an empty data directory from a backup.
    Restore(RestoreArgs),
    /// Remove old history to save space (irreversible; stop the server and back up first).
    Compact(CompactArgs),
    /// Save a server URL and credentials for later commands (in ~/.config/talaan, mode 0600).
    Login(LoginArgs),
    /// Forget the saved login.
    Logout,
    /// Inspect or change a Raft cluster (uses `[cluster]` from the config for the secret).
    #[cfg(feature = "raft")]
    #[command(subcommand)]
    Cluster(ClusterCmd),
}

#[cfg(feature = "raft")]
#[derive(Subcommand)]
enum ClusterCmd {
    /// Show this member's view: leader, term, voters, members.
    Status(ClusterTarget),
    /// Add a member. It copies the directory as a learner first, then votes (unless --learner).
    /// Never re-add a removed id with empty data: give it a new id.
    Add {
        id: u64,
        #[arg(long)]
        raft_url: String,
        #[arg(long)]
        ldap_url: String,
        #[arg(long)]
        api_url: String,
        /// Keep it as a read replica that never votes.
        #[arg(long)]
        learner: bool,
        /// The joiner's certificate pin (`sha256/<base64>` of its SPKI). Required in certs mode.
        #[arg(long)]
        spki: Option<String>,
        #[command(flatten)]
        target: ClusterTarget,
    },
    /// Set the certificate pin a member's record is bound to, to renew its key. Run it before
    /// restarting that member with the new certificate: its peers refuse it in between.
    Rebind {
        id: u64,
        #[arg(long)]
        spki: String,
        #[command(flatten)]
        target: ClusterTarget,
    },
    /// Give an existing member new addresses, e.g. Raft moving to its own port
    /// (`[cluster] raft_listen`). Only for the SAME member at a new address. Unset addresses stay.
    Move {
        id: u64,
        #[arg(long)]
        raft_url: Option<String>,
        #[arg(long)]
        ldap_url: Option<String>,
        #[arg(long)]
        api_url: Option<String>,
        #[command(flatten)]
        target: ClusterTarget,
    },
    /// Remove a member (not the last voter).
    Remove {
        id: u64,
        #[command(flatten)]
        target: ClusterTarget,
    },
}

#[cfg(feature = "raft")]
#[derive(Args)]
struct ClusterTarget {
    /// A member's HTTP URL (default: this member's raft_url). Changes go to the leader.
    #[arg(long)]
    url: Option<String>,
}

#[derive(Args, Default)]
struct ServeArgs {
    /// Start a NEW cluster from an existing server's talaan.redb (copied aside first), keeping
    /// every change and its history. Member 1 only, with empty data; add the others afterwards.
    /// Also TALAAN_SEED_FROM (for Kubernetes): then it only acts on the founder of a cluster with
    /// no Raft state yet, so it is safe to leave set.
    #[arg(long)]
    seed_from: Option<PathBuf>,
}

#[derive(Args)]
struct CompactArgs {
    /// Remove history before this sequence number, or at and before this RFC 3339 time. On a cluster
    /// member the leader resolves a time once.
    #[arg(long)]
    before: String,
    /// Confirm: removed history cannot be searched or restored afterwards.
    #[arg(long)]
    yes: bool,
}

#[derive(Args)]
struct LoginArgs {
    /// The server's HTTP URL, e.g. http://talaan:8080
    url: String,
    #[arg(short, long)]
    user: Option<String>,
    #[arg(short, long, env = "TALAAN_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    #[arg(long, env = "TALAAN_API_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Write an example config file.
    Init,
    /// Print the effective configuration, without secrets.
    Show,
    /// Enable a module, e.g. `enable monitoring metrics`, `enable api`.
    Enable { module: Vec<String> },
    /// Disable a module, e.g. `disable monitoring otlp`.
    Disable { module: Vec<String> },
}

#[derive(Args)]
struct BackupArgs {
    /// Output file, a directory (gets talaan-<UTC time>.jsonl), or `-` for stdout.
    #[arg(short, long)]
    output: PathBuf,
    /// Back up a running server over HTTP instead of reading the data directory.
    /// Without it, the saved login (`talaan login`) is used if there is one.
    #[arg(long, env = "TALAAN_URL")]
    url: Option<String>,
    /// Read the local data directory even when a login is saved.
    #[arg(long)]
    offline: bool,
    /// Login name (`admin`, a uid, or a full DN) for --url.
    #[arg(short, long)]
    user: Option<String>,
    /// Password for --user.
    #[arg(short, long, env = "TALAAN_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    /// API token for --url, instead of --user/--password.
    #[arg(long, env = "TALAAN_API_TOKEN", hide_env_values = true)]
    token: Option<String>,
}

#[derive(Args)]
struct RestoreArgs {
    /// Backup file made by `talaan backup`.
    #[arg(long)]
    backup_file: PathBuf,
    /// Stop at this sequence number or RFC 3339 time (point-in-time restore).
    #[arg(long)]
    until: Option<String>,
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("talaan: {msg}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let path = config::default_path(cli.config.as_deref());
    match cli.cmd.unwrap_or(Cmd::Serve(ServeArgs::default())) {
        Cmd::Serve(a) => serve(path.as_deref(), a),
        Cmd::Config(c) => config_cmd(c, cli.config.as_deref().unwrap_or(Path::new("talaan.toml"))),
        Cmd::Backup(b) => backup(b, path.as_deref()),
        Cmd::Compact(c) => {
            if !c.yes {
                return fail(
                    "compacting removes history for good: take a backup first, then add --yes",
                );
            }
            match config::Config::read(path.as_deref()) {
                Ok(cfg) if cfg.cluster.is_some() => compact_member(path.as_deref(), &c.before),
                Ok(cfg) => match ops::compact(&cfg, &c.before) {
                    Ok((n, cutoff, clamped)) => {
                        if clamped {
                            println!(
                                "--before is beyond the last event: cut at seq {cutoff} (one past the last event) instead"
                            );
                        }
                        println!(
                            "removed {n} events before seq {cutoff}; the current directory is unchanged"
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                Err(e) => fail(e),
            }
        }
        Cmd::Login(l) => login(l),
        #[cfg(feature = "raft")]
        Cmd::Cluster(c) => cluster_cmd(c, path.as_deref()),
        Cmd::Logout => {
            let p = ops::credentials_path();
            match std::fs::remove_file(&p) {
                Ok(()) => {
                    println!("forgot the saved login ({})", p.display());
                    ExitCode::SUCCESS
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("no saved login");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Cmd::Restore(r) => match config::Config::read(path.as_deref())
            .and_then(|cfg| ops::restore(&cfg, &r.backup_file, r.until.as_deref()))
        {
            Ok((n, head)) => {
                println!("restored {n} events; log head is now {head}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
    }
}

fn config_cmd(c: ConfigCmd, path: &Path) -> ExitCode {
    let result = match c {
        ConfigCmd::Init => ops::init_config(path).map(|_| format!("wrote {}", path.display())),
        ConfigCmd::Show => {
            config::Config::read(Some(path).filter(|p| p.exists())).map(|c| ops::show(&c))
        }
        ConfigCmd::Enable { module } => toggle(path, &module, true),
        ConfigCmd::Disable { module } => toggle(path, &module, false),
    };
    match result {
        Ok(msg) => {
            println!("{}", msg.trim_end());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn toggle(path: &Path, words: &[String], on: bool) -> Result<String, String> {
    let name = ops::module_name(words)?;
    ops::set_module(path, name, on)?;
    let compiled = config::MODULES.iter().any(|(n, c)| *n == name && *c);
    let mut msg = format!(
        "{name} {} in {}; restart talaan to apply",
        if on { "enabled" } else { "disabled" },
        path.display()
    );
    if on && !compiled {
        msg.push_str(&format!(
            "\nnote: this build does not include `{name}`; rebuild with --features {name}"
        ));
    }
    Ok(msg)
}

#[cfg(feature = "api")]
fn login(l: LoginArgs) -> ExitCode {
    let saved = ops::SavedLogin {
        url: l.url.clone(),
        token: l.token,
        user: l.user,
        password: l.password,
    };
    let Some(auth) = saved.auth() else {
        return fail("give --token, or --user and --password");
    };
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(ops::check_login(&l.url, &auth)) {
        return fail(e);
    }
    let p = ops::credentials_path();
    match ops::save_login(&p, &saved) {
        Ok(()) => {
            println!(
                "logged in to {}; saved in {} (mode 0600)",
                l.url,
                p.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(not(feature = "api"))]
fn login(_: LoginArgs) -> ExitCode {
    fail("this build has no `api` feature")
}

fn backup(mut b: BackupArgs, path: Option<&Path>) -> ExitCode {
    // No URL given: use the saved login, unless --offline.
    if b.url.is_none()
        && !b.offline
        && b.user.is_none()
        && b.token.is_none()
        && let Some(saved) = ops::load_login(&ops::credentials_path())
    {
        eprintln!(
            "using the saved login for {} (--offline reads the local data directory)",
            saved.url
        );
        b.url = Some(saved.url.clone());
        b.token = saved.token;
        b.user = saved.user;
        b.password = saved.password;
    }
    let out = ops::resolve_output(&b.output);
    let result = match &b.url {
        #[cfg(feature = "api")]
        Some(url) => {
            let auth = match (b.token, b.user, b.password) {
                (_, Some(u), Some(p)) => ops::Auth::Login(u, p),
                (Some(t), None, _) => ops::Auth::Token(t),
                _ => return fail("--url needs --token, or --user and --password"),
            };
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(ops::backup_online(url, auth, &out))
        }
        #[cfg(not(feature = "api"))]
        Some(_) => return fail("this build has no `api` feature; use an offline backup"),
        None => config::Config::read(path).and_then(|cfg| ops::backup_offline(&cfg, &out)),
    };
    match result {
        Ok(n) => {
            eprintln!("backed up {n} events to {}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn serve(path: Option<&Path>, args: ServeArgs) -> ExitCode {
    let cfg = match config::Config::load(path) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    // Telemetry before the runtime: the OTLP exporter uses a blocking HTTP client.
    let filter = EnvFilter::try_from_env("TALAAN_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let (json, text) = if cfg.log_format == "text" {
        (None, Some(tracing_subscriber::fmt::layer()))
    } else {
        (Some(tracing_subscriber::fmt::layer().json()), None)
    };
    let registry = tracing_subscriber::registry()
        .with(filter)
        .with(json)
        .with(text);
    #[cfg(feature = "otlp")]
    let provider = if cfg.active("otlp") {
        match talaan_otel::layer("talaan") {
            Ok((layer, provider)) => {
                registry.with(layer).init();
                Some(provider)
            }
            Err(e) => return fail(e),
        }
    } else {
        registry.init();
        None
    };
    #[cfg(not(feature = "otlp"))]
    registry.init();

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let code = rt.block_on(async {
        if let Err(e) = server::start_with(
            &cfg,
            &server::StartOptions {
                seed_from_env: args.seed_from.is_none()
                    && std::env::var_os("TALAAN_SEED_FROM").is_some(),
                seed_from: args
                    .seed_from
                    .or_else(|| std::env::var_os("TALAAN_SEED_FROM").map(PathBuf::from)),
                #[cfg(all(feature = "raft", feature = "test-hooks"))]
                raft_observer: None,
            },
        )
        .await
        {
            tracing::error!(error = %e, "startup failed");
            return ExitCode::FAILURE;
        }
        shutdown_signal().await;
        tracing::info!("shutting down");
        ExitCode::SUCCESS
    });
    #[cfg(feature = "otlp")]
    if let Some(p) = provider {
        let _ = p.shutdown();
    }
    code
}

/// SIGTERM (Kubernetes, systemd) or Ctrl-C. Every write is already committed, so stopping
/// at any point is safe.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

#[cfg(feature = "raft")]
/// `talaan compact` on a cluster member: the leader runs the windows (`POST /raft/compact`), this
/// sends one at a time until the leader reports done. A time is resolved by the leader once, and its
/// sequence is sent on every later window, so the cut does not drift.
#[cfg(feature = "raft")]
fn compact_member(path: Option<&Path>, before: &str) -> ExitCode {
    const MAX_RETRIES: u32 = 10;
    let cfg = match config::Config::load(path) {
        Ok(cfg) => cfg,
        Err(e) => return fail(e),
    };
    let Some(cl) = &cfg.cluster else {
        return fail("this config has no [cluster] section");
    };
    if !matches!(cl.auth, config::ClusterAuth::Secret) {
        return fail(
            "cluster compaction needs cluster.auth = \"secret\": the certificate listener refuses it",
        );
    }
    let secret = cl.secret.clone().unwrap_or_default();
    let base = own_raft_url(&cfg, cl);
    let ca = match &cl.raft_ca_file {
        Some(f) => match std::fs::read(f) {
            Ok(b) => Some(b),
            Err(e) => return fail(format!("cluster.raft_ca_file {}: {e}", f.display())),
        },
        None => None,
    };
    let before = before.trim();
    let requested = before.parse::<u64>().ok();
    let mut cut = match requested {
        Some(s) => serde_json::json!(s),
        None => serde_json::json!(before),
    };
    let members: Vec<String> = cl.members.values().map(|m| m.raft_url.clone()).collect();
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let (mut tries, mut wait) = (0u32, std::time::Duration::from_secs(1));
        let mut windows = 0u64;
        loop {
            match ops::compact_window(&base, &secret, ca.as_deref(), &cut, &members).await {
                Ok(r) => {
                    // From the first answer on, the cut is the sequence the leader resolved, clamped
                    // to head + 1 there; later windows run toward that same cut.
                    if windows == 0 && requested.is_some_and(|q| q > r.before) {
                        println!(
                            "--before is beyond the last event: cut at seq {} (one past the last event) instead",
                            r.before
                        );
                    }
                    cut = serde_json::json!(r.before);
                    tries = 0;
                    wait = std::time::Duration::from_secs(1);
                    windows += 1;
                    if r.done {
                        println!(
                            "compacted: history before seq {} is cut on the cluster (scanned to {})",
                            r.before, r.scanned
                        );
                        return ExitCode::SUCCESS;
                    }
                    // A cut of n sequences takes ceil(n / window) windows; allow some slack, then stop.
                    let cap = r.before.div_ceil(talaan_raft::COMPACT_WINDOW) + 10;
                    if windows >= cap {
                        return fail(format!(
                            "not done after {windows} windows toward seq {}; the leader may be cutting slower than expected",
                            r.before
                        ));
                    }
                    println!("window done: scanned to seq {} of {}", r.scanned, r.before);
                }
                Err((true, e)) if tries < MAX_RETRIES => {
                    tries += 1;
                    eprintln!(
                        "talaan: {e}; retrying in {}s ({tries}/{MAX_RETRIES})",
                        wait.as_secs()
                    );
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(std::time::Duration::from_secs(16));
                }
                Err((_, e)) => return fail(e),
            }
        }
    })
}

/// Without the raft feature there is no cluster to talk to.
#[cfg(not(feature = "raft"))]
fn compact_member(_path: Option<&Path>, _before: &str) -> ExitCode {
    fail("compacting a cluster member needs a build with the raft feature")
}

/// This member's own Raft URL: its raft_url from the config (the name its certificate carries),
/// else this host's raft_listen, else the HTTP listener (which then serves /raft/*).
#[cfg(feature = "raft")]
fn own_raft_url(cfg: &config::Config, cl: &config::ClusterConfig) -> String {
    cl.id
        .and_then(|id| cl.members.get(&id.to_string()))
        .map(|m| m.raft_url.clone())
        .unwrap_or_else(|| {
            format!(
                "{}://{}",
                if cl.raft_listen.is_some() && !cl.insecure_raft {
                    "https"
                } else {
                    "http"
                },
                cl.raft_listen
                    .as_deref()
                    .unwrap_or(&cfg.http.listen)
                    .replace("0.0.0.0", "127.0.0.1")
                    .replace("[::]", "[::1]")
            )
        })
}

#[cfg(feature = "raft")]
fn cluster_cmd(c: ClusterCmd, path: Option<&Path>) -> ExitCode {
    // load(), as `serve` does: it reads secret_file and takes the id from the host name.
    let cfg = match config::Config::load(path) {
        Ok(cfg) => cfg,
        Err(e) => return fail(e),
    };
    let Some(cl) = &cfg.cluster else {
        return fail("this config has no [cluster] section");
    };
    // certs mode: the member certificate is the only credential, so the secret is not sent.
    let secret = match cl.auth {
        config::ClusterAuth::Certs => String::new(),
        _ => cl.secret.clone().unwrap_or_default(),
    };
    let own = own_raft_url(&cfg, cl);
    let members: Vec<String> = cl.members.values().map(|m| m.raft_url.clone()).collect();
    let ca = match &cl.raft_ca_file {
        Some(f) => match std::fs::read(f) {
            Ok(b) => Some(b),
            Err(e) => return fail(format!("cluster.raft_ca_file {}: {e}", f.display())),
        },
        None => None,
    };
    let base = |t: &ClusterTarget| t.url.clone().unwrap_or_else(|| own.clone());
    let call = match &c {
        ClusterCmd::Status(t) => (
            base(t),
            reqwest::Method::GET,
            "/raft/status".to_string(),
            None,
        ),
        ClusterCmd::Add {
            id,
            raft_url,
            ldap_url,
            api_url,
            learner,
            spki,
            target,
        } => {
            if let Some(p) = spki.as_deref().filter(|p| !config::is_spki_pin(p)) {
                return fail(format!("--spki {p}: not a sha256/<base64> pin"));
            }
            (
                base(target),
                reqwest::Method::POST,
                "/raft/members".to_string(),
                Some(serde_json::json!({
                    "id": id,
                    "member": { "raft_url": raft_url, "ldap_url": ldap_url, "api_url": api_url, "spki": spki },
                    "voter": !learner,
                })),
            )
        }
        ClusterCmd::Rebind { id, spki, target } => {
            if !config::is_spki_pin(spki) {
                return fail(format!("--spki {spki}: not a sha256/<base64> pin"));
            }
            (
                base(target),
                reqwest::Method::PUT,
                format!("/raft/members/{id}/spki"),
                Some(serde_json::json!({ "spki": spki })),
            )
        }
        ClusterCmd::Move {
            id,
            raft_url,
            ldap_url,
            api_url,
            target,
        } => {
            // Fill in what isn't changing from the member's current addresses.
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            let st = match rt.block_on(ops::cluster_call(
                &base(target),
                &secret,
                ca.as_deref(),
                reqwest::Method::GET,
                "/raft/status",
                None,
                &members,
            )) {
                Ok(st) => st,
                Err(e) => return fail(e),
            };
            let Some(now) = st.members.get(id) else {
                return fail(format!("no member {id}"));
            };
            let moved = talaan_raft::Member {
                raft_url: raft_url.clone().unwrap_or_else(|| now.raft_url.clone()),
                ldap_url: ldap_url.clone().unwrap_or_else(|| now.ldap_url.clone()),
                api_url: api_url.clone().unwrap_or_else(|| now.api_url.clone()),
                spki: now.spki.clone(),
            };
            (
                base(target),
                reqwest::Method::PUT,
                format!("/raft/members/{id}"),
                Some(serde_json::to_value(&moved).expect("a Member serializes")),
            )
        }
        ClusterCmd::Remove { id, target } => (
            base(target),
            reqwest::Method::DELETE,
            format!("/raft/members/{id}"),
            None,
        ),
    };
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(ops::cluster_call(
        &call.0,
        &secret,
        ca.as_deref(),
        call.1,
        &call.2,
        call.3,
        &members,
    )) {
        Ok(st) => {
            println!(
                "member {} is {}; leader {}; term {}; applied {}",
                st.id,
                st.state,
                st.leader.map_or("none".into(), |l| l.to_string()),
                st.term,
                st.last_applied.map_or("-".into(), |a| a.to_string())
            );
            println!("voters: {:?}", st.voters);
            for (id, m) in &st.members {
                let role = if st.voters.contains(id) {
                    "voter"
                } else {
                    "learner"
                };
                println!("  {id}  {role:7}  {}  {}", m.raft_url, m.ldap_url);
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}
