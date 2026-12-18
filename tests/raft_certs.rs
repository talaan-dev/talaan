//! Certificate mode against a real server: one founding member serving its Raft
//! listener over TLS, with a chain generated at test time (never committed keys). Covers: plain HTTP
//! is refused, a member certificate is answered with the mode and the pins, a certificate that names
//! no member or chains without a pinned intermediate is refused, and a revoked member is refused on
//! the live server. With `test-hooks`, two founding members replicate over TLS in certificate and both
//! mode, and the header observer checks what each member's Raft routes receive.
#![cfg(all(feature = "raft", feature = "ldaps"))]

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    SanType,
};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use talaan::config::{Config, is_spki_pin};
use talaan::raft_certs::pin_of;
use talaan::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLUSTER: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";
const SECRET: &str = "cluster-secret-for-the-certificate-test-only-0123";

/// The test PKI, written once per test process: a root, a member intermediate under it, and leaves.
struct Pki {
    dir: tempfile::TempDir,
    /// The pin of the intermediate, in the config form.
    pin: String,
    /// The key pins of the leaves member 1 (`m1`) and member 2 (`p2`) present: what `cluster rebind` sets.
    m1_pin: String,
    p2_pin: String,
}

static PKI: OnceLock<Pki> = OnceLock::new();

/// One cluster test at a time: `free_port` releases its port before the server binds it, so tests run
/// side by side can be handed the same port (seen on Windows).
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn pki() -> &'static Pki {
    PKI.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let (root, root_issuer) = ca("talaan raft test root (test only)", None);
        let (int, int_issuer) = ca(
            "talaan raft test member intermediate (test only)",
            Some(&root_issuer),
        );
        let write = |name: &str, body: String| std::fs::write(dir.path().join(name), body).unwrap();
        write("ca.pem", root.pem());
        write("int.pem", int.pem());
        let member = |name: &str,
                      sans: Vec<SanType>,
                      ekus: Vec<ExtendedKeyUsagePurpose>,
                      issuer: &Issuer<'_, KeyPair>| {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.subject_alt_names = sans;
            p.extended_key_usages = ekus;
            let cert = p.signed_by(&key, issuer).unwrap();
            write(&format!("{name}.pem"), cert.pem());
            write(&format!("{name}.key"), key.serialize_pem());
            cert
        };
        let uri = |n: u32| {
            SanType::URI(
                format!("urn:talaan:{CLUSTER}:member:{n}")
                    .try_into()
                    .unwrap(),
            )
        };
        let dns = |h: &str| SanType::DnsName(h.try_into().unwrap());
        let client = || vec![ExtendedKeyUsagePurpose::ClientAuth];
        let m1 = member(
            "m1",
            vec![uri(1), dns("localhost")],
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            &int_issuer,
        );
        let m2 = member("m2", vec![uri(2)], client(), &int_issuer);
        // Member 2 of a two-member cluster: one leaf with the URI identity and the DNS name of its raft_url.
        let p2 = member(
            "p2",
            vec![uri(2), dns("localhost")],
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
            &int_issuer,
        );
        write("p2-chain.pem", format!("{}{}", p2.pem(), int.pem()));
        let nomember = member("nomember", vec![dns("client.test")], client(), &int_issuer);
        let direct = member("direct", vec![uri(3)], client(), &root_issuer);
        write("m1-chain.pem", format!("{}{}", m1.pem(), int.pem()));
        write("m2-chain.pem", format!("{}{}", m2.pem(), int.pem()));
        write(
            "nomember-chain.pem",
            format!("{}{}", nomember.pem(), int.pem()),
        );
        write("direct-chain.pem", direct.pem());
        // Member 2's id under a different key, and an id no test config lists, both under the pinned intermediate.
        let m2b = member("m2b", vec![uri(2)], client(), &int_issuer);
        write("m2b-chain.pem", format!("{}{}", m2b.pem(), int.pem()));
        let m3 = member("m3", vec![uri(3)], client(), &int_issuer);
        write("m3-chain.pem", format!("{}{}", m3.pem(), int.pem()));
        let pin = pin_of(int.der()).unwrap();
        let m1_pin = pin_of(m1.der()).unwrap();
        let p2_pin = pin_of(p2.der()).unwrap();
        Pki {
            dir,
            pin,
            m1_pin,
            p2_pin,
        }
    })
}

/// A CA called `name`, signed by `parent` or self-signed.
fn ca(
    name: &str,
    parent: Option<&Issuer<'_, KeyPair>>,
) -> (rcgen::Certificate, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.distinguished_name.push(DnType::CommonName, name);
    let cert = match parent {
        Some(issuer) => p.signed_by(&key, issuer).unwrap(),
        None => p.self_signed(&key).unwrap(),
    };
    (cert, Issuer::new(p, key))
}

fn pin() -> &'static str {
    &pki().pin
}

fn fixture(name: &str) -> PathBuf {
    pki().dir.path().join(name)
}

/// The address `localhost` resolves to first. Raft listeners bind it so a member's `localhost`
/// raft_url connects at once: on Windows `localhost` tries `::1` first, and a listener on
/// 127.0.0.1 only is reached after the ~300 ms IPv6 fallback, past the vote RPC timeout.
fn loopback() -> std::net::IpAddr {
    use std::net::ToSocketAddrs;
    ("localhost", 0)
        .to_socket_addrs()
        .unwrap()
        .next()
        .expect("localhost resolves")
        .ip()
}

fn free_port() -> u16 {
    StdListener::bind((loopback(), 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The founding member (id 1) in certificate mode, its Raft listener on `port`.
fn config(dir: &Path, port: u16, mode: &str) -> Config {
    config_as(dir, 1, &[(1, port)], mode)
}

/// Member `id` of a cluster whose founding list is `members` (member id, Raft port), in certificate mode.
/// Member 1 serves the `m1` leaf, every other member the `p2` leaf (both name `localhost`).
fn config_as(dir: &Path, id: u64, members: &[(u64, u16)], mode: &str) -> Config {
    let port = members
        .iter()
        .find(|(m, _)| *m == id)
        .expect("this member is listed")
        .1;
    let stem = if id == 1 { "m1" } else { "p2" };
    let mut member_list = String::new();
    for (m, p) in members {
        member_list += &format!(
            "\n[cluster.members.\"{m}\"]\nraft_url = \"https://localhost:{p}\"\n\
             ldap_url = \"ldap://localhost:3389\"\napi_url = \"http://localhost:8080\"\n"
        );
    }
    let toml = format!(
        r#"
data_dir = '{dir}'
suffix = "dc=example,dc=org"
admin_password = "long-enough-pass"
api_token = "{token}"

[ldap]
listen = "127.0.0.1:0"

[http]
listen = "127.0.0.1:0"

[cluster]
id = {id}
secret = "{SECRET}"
raft_listen = "{raft_listen}"
raft_tls_cert = '{cert}'
raft_tls_key = '{key}'
raft_ca_file = '{ca}'
auth = "{mode}"
forward_writes = true
cluster_id = "{CLUSTER}"
member_intermediates = ["{pin}"]
{member_list}"#,
        dir = dir.display(),
        token = "x".repeat(32),
        cert = fixture(&format!("{stem}-chain.pem")).display(),
        key = fixture(&format!("{stem}.key")).display(),
        ca = fixture("ca.pem").display(),
        pin = pin(),
        raft_listen = SocketAddr::new(loopback(), port),
    );
    // Cluster mode needs the paging key file: not readable by others, at least 32 bytes.
    let paging = dir.join("paging.key");
    std::fs::write(&paging, "k".repeat(40)).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&paging, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let toml = toml.replace(
        "[ldap]\nlisten = \"127.0.0.1:0\"\n",
        &format!(
            "[ldap]\nlisten = \"127.0.0.1:0\"\npaging_key_file = '{}'\n",
            paging.display()
        ),
    );
    let path = dir.join("talaan.toml");
    std::fs::write(&path, toml).unwrap();
    let mut cfg = Config::read_with(Some(&path), |_| None).unwrap();
    cfg.resolve().unwrap();
    cfg
}

/// A client that presents `chain` (certificate and intermediate) with `key`, trusts only the test root,
/// and reaches `localhost` at `addr`.
fn client(addr: SocketAddr, chain: &str, key: &str) -> reqwest::Client {
    let mut pem = std::fs::read(fixture(key)).unwrap();
    pem.extend(std::fs::read(fixture(chain)).unwrap());
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(
            &std::fs::read(fixture("ca.pem")).unwrap(),
        )
        .unwrap()])
        .identity(reqwest::Identity::from_pem(&pem).unwrap())
        .resolve("localhost", addr)
        .build()
        .unwrap()
}

fn url(port: u16, path: &str) -> String {
    format!("https://localhost:{port}{path}")
}

async fn wait_for_leader(raft: &talaan_raft::TalaanRaft) {
    wait_for_leader_timed(&[(1, raft)], std::time::Instant::now()).await
}

/// Waits until the first member is leader, polling every member's status every 100 ms. Each change of
/// a member's state, term or leader is recorded with the time since `since` (when the members were
/// started). The timeline is printed on success too, so it shows in the output of a failing test.
async fn wait_for_leader_timed(
    members: &[(u64, &talaan_raft::TalaanRaft)],
    since: std::time::Instant,
) {
    let mut timelines: Vec<(u64, Vec<(u128, String)>)> =
        members.iter().map(|(id, _)| (*id, Vec::new())).collect();
    let mut last: Vec<Option<(String, u64, Option<u64>)>> = vec![None; members.len()];
    let timeline = |timelines: &[(u64, Vec<(u128, String)>)]| {
        timelines
            .iter()
            .map(|(id, t)| {
                let lines: Vec<String> = t
                    .iter()
                    .map(|(ms, what)| format!("    {ms:>6} ms  {what}"))
                    .collect();
                format!("  member {id}:\n{}", lines.join("\n"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    for _ in 0..100 {
        for (i, (_, raft)) in members.iter().enumerate() {
            let s = talaan_raft::status(raft);
            let now = (s.state.clone(), s.term, s.leader);
            if last[i].as_ref() != Some(&now) {
                let what = format!("state={} term={} leader={:?}", now.0, now.1, now.2);
                timelines[i].1.push((since.elapsed().as_millis(), what));
                last[i] = Some(now);
            }
        }
        if last[0]
            .as_ref()
            .is_some_and(|(state, _, _)| state == "Leader")
        {
            let first = timelines
                .iter()
                .filter_map(|(_, t)| t.first().map(|(ms, _)| *ms))
                .min()
                .unwrap_or_default();
            eprintln!(
                "leader after {} ms; first state recorded at {first} ms\n{}",
                since.elapsed().as_millis(),
                timeline(&timelines)
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let founder = talaan_raft::status(members[0].1);
    #[cfg(feature = "test-hooks")]
    {
        let log = trace_log();
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(300)..].join("\n");
        panic!(
            "the founding member never became leader. founder status: {founder:?}\n\
             --- member timelines ---\n{}\n\
             --- trace lines (vote|elect|unreachable|timeout|error|connect|handshake|rpc), up to 400 ---\n{}\n\
             --- last 300 trace lines (talaan, talaan_raft, openraft at debug) ---\n{tail}",
            timeline(&timelines),
            trace_excerpt()
        );
    }
    #[cfg(not(feature = "test-hooks"))]
    panic!(
        "the founding member never became leader. founder status: {founder:?}\n{}",
        timeline(&timelines)
    );
}

/// The trace lines that mention a vote, election, timeout, error, connection or RPC, from the whole
/// run: the first 200 and the last 200 when there are more than 400.
#[cfg(feature = "test-hooks")]
fn trace_excerpt() -> String {
    const KEYS: [&str; 8] = [
        "vote",
        "elect",
        "unreachable",
        "timeout",
        "error",
        "connect",
        "handshake",
        "rpc",
    ];
    let log = trace_log();
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| {
            let l = l.to_lowercase();
            KEYS.iter().any(|k| l.contains(k))
        })
        .collect();
    if lines.len() <= 400 {
        return lines.join("\n");
    }
    format!(
        "{}\n... {} lines omitted ...\n{}",
        lines[..200].join("\n"),
        lines.len() - 400,
        lines[lines.len() - 200..].join("\n")
    )
}

/// Test-only trace capture: talaan, talaan-raft and openraft at debug, into memory. A failing wait
/// for leadership prints the tail, so the CI log shows what Raft did (RPC errors, elections).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Default)]
struct TraceBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

#[cfg(feature = "test-hooks")]
impl std::io::Write for TraceBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "test-hooks")]
fn trace_log() -> String {
    static BUF: OnceLock<TraceBuf> = OnceLock::new();
    let buf = BUF.get_or_init(|| {
        let buf = TraceBuf::default();
        let writer = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_env_filter("talaan=debug,talaan_raft=debug,openraft=debug")
            .finish();
        let _ = tracing::subscriber::set_global_default(sub);
        buf
    });
    String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned()
}

#[tokio::test]
async fn certificate_mode_refuses_plain_http_unnamed_and_revoked_members() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let run = server::start(&config(dir.path(), port, "certs"))
        .await
        .expect("start");
    let addr = run.raft_addr.expect("raft listener");
    let cl = run.cluster.clone().expect("clustered");
    let raft = cl.raft().expect("started");
    wait_for_leader(raft).await;

    // 1. Plain HTTP is not answered on the Raft port: the TLS listener rejects the request.
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /raft/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        !reply.contains("200 OK"),
        "plain HTTP was answered: {reply}"
    );

    // 2. Member 2's certificate (chained through the pinned intermediate) gets the status, with the mode
    //    and the pins, and the release the gate reads.
    let member = client(addr, "m2-chain.pem", "m2.key");
    let resp = member
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let st: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(st["mode"], "certs");
    assert_eq!(st["release"], env!("CARGO_PKG_VERSION"));
    assert_eq!(st["accepted_member_spki"], serde_json::json!([pin()]));
    // The pin the server computes from its own chain equals the one openssl gives for the intermediate.
    assert_eq!(st["cert_issuer_spki"], pin());

    // 3. A certificate that names no member (DNS SAN only) is refused on the Raft routes.
    let unnamed = client(addr, "nomember-chain.pem", "nomember.key")
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(unnamed.status(), 403);

    // 4. A member certificate signed directly by the root, not through a pinned intermediate, does not
    //    get a connection at all.
    let direct = client(addr, "direct-chain.pem", "direct.key")
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await;
    assert!(
        direct.is_err(),
        "a certificate outside the pins was accepted"
    );

    // 5. Revoke member 2 on the live server: its next request is refused.
    talaan_raft::revoke_member(raft, &cl.access(), 2)
        .await
        .expect("revoke");
    let revoked = member
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), 403, "a revoked member was answered");
}

/// Membership changes are refused on the live certificate listener, and a plain-HTTP joiner URL is
/// refused first. The member list does not change.
#[tokio::test]
async fn membership_changes_are_refused_on_the_certificate_listener() {
    let _serial = SERIAL.lock().await;
    for mode in ["certs", "both"] {
        refuse_membership_changes(mode).await;
    }
}

async fn refuse_membership_changes(mode: &str) {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let run = server::start(&config(dir.path(), port, mode))
        .await
        .expect("start");
    let addr = run.raft_addr.expect("raft listener");
    let cl = run.cluster.clone().expect("clustered");
    wait_for_leader(cl.raft().expect("started")).await;
    let member = client(addr, "m2-chain.pem", "m2.key");
    let members_before: serde_json::Value = member
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let body = serde_json::json!({
        "id": 5,
        "member": {"raft_url": "http://localhost:7946", "ldap_url": "ldap://localhost:3389", "api_url": "http://localhost:8080"},
        "voter": true
    });
    let plain = member
        .post(url(port, "/raft/members"))
        .bearer_auth(SECRET)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(plain.status(), 422, "an http:// joiner URL was not refused");
    let mut secure = body.clone();
    secure["member"]["raft_url"] = "https://localhost:7947".into();
    let add = member
        .post(url(port, "/raft/members"))
        .bearer_auth(SECRET)
        .json(&secure)
        .send()
        .await
        .unwrap();
    assert_eq!(add.status(), 403);
    assert!(add.text().await.unwrap().contains("secret"));
    let put_plain = member
        .put(url(port, "/raft/members/1"))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({"raft_url": "http://localhost:7946", "ldap_url": "ldap://localhost:3389", "api_url": "http://localhost:8080"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        put_plain.status(),
        422,
        "an http:// address change was not refused"
    );
    let put = member
        .put(url(port, "/raft/members/1"))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({"raft_url": "https://localhost:7946", "ldap_url": "ldap://localhost:3389", "api_url": "http://localhost:8080"}))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 403);
    assert!(put.text().await.unwrap().contains("secret"));
    let del = member
        .delete(url(port, "/raft/members/1"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 403);
    let members_after: serde_json::Value = member
        .get(url(port, "/raft/status"))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        members_before["members"], members_after["members"],
        "the member list changed"
    );
}

#[test]
fn the_test_pin_is_in_the_config_form() {
    assert!(is_spki_pin(pin()));
}

/// The binary's real client-certificate verifier decides who reaches the library's gate: a client with no
/// certificate never completes the handshake, and a member certificate is admitted by the library's
/// certificate-only admission (not 401). No PeerIdentity is injected anywhere in this test.
#[tokio::test]
async fn certificate_mode_handshake_and_protocol_admission() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let run = server::start(&config(dir.path(), port, "certs"))
        .await
        .expect("start");
    let addr = run.raft_addr.expect("raft listener");
    let cl = run.cluster.clone().expect("clustered");
    wait_for_leader(cl.raft().expect("started")).await;

    // No client certificate: the handshake is refused, even with the cluster secret.
    let bare = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(
            &std::fs::read(fixture("ca.pem")).unwrap(),
        )
        .unwrap()])
        .resolve("localhost", addr)
        .build()
        .unwrap();
    assert!(
        bare.get(url(port, "/raft/status"))
            .bearer_auth(SECRET)
            .send()
            .await
            .is_err(),
        "a client without a certificate completed the handshake"
    );

    // A member certificate passes the handshake and the library's certificate admission.
    let member = client(addr, "m2-chain.pem", "m2.key");
    let append = member
        .post(url(port, "/raft/append"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_ne!(
        append.status(),
        401,
        "the member certificate was not admitted"
    );
}

/// Request heads seen by a member: (path, whether an Authorization header was present).
#[cfg(feature = "test-hooks")]
type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, bool)>>>;

/// Start options whose observer records each Raft request's path and Authorization presence.
#[cfg(feature = "test-hooks")]
fn recording() -> (Seen, server::StartOptions) {
    let seen: Seen = Seen::default();
    let sink = seen.clone();
    let observer = server::RaftObserver(std::sync::Arc::new(
        move |path: &str, headers: &axum::http::HeaderMap| {
            sink.lock()
                .unwrap()
                .push((path.to_string(), headers.contains_key("authorization")));
        },
    ));
    (
        seen,
        server::StartOptions {
            raft_observer: Some(observer),
            ..Default::default()
        },
    )
}

/// Adds the `ou=people` base and `dn` through `dir`. The base entries appear once the cluster has
/// bootstrapped, so the write is retried for up to 10 s. Directory calls block on the Raft runtime, so
/// they run on a blocking thread.
async fn add_user(
    dir: Arc<talaan_core::Directory>,
    dn: &'static str,
    uid: &'static str,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let admin = talaan_core::Principal::Admin("cn=test".into());
        let ou = || {
            talaan_core::Entry::new("ou=people,dc=example,dc=org")
                .with("objectClass", &["organizationalUnit"])
                .with("ou", &["people"])
        };
        let user = || {
            talaan_core::Entry::new(dn)
                .with("objectClass", &["inetOrgPerson"])
                .with("uid", &[uid])
                .with("cn", &["Test"])
                .with("sn", &["T"])
                .with("userPassword", &["test-password-1"])
        };
        let mut last = Err("no attempt".to_string());
        for _ in 0..100 {
            let _ = dir.add(&admin, ou());
            match dir.add(&admin, user()) {
                Ok(_) => return Ok(()),
                Err(e) => last = Err(format!("{e:?}")),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        last
    })
    .await
    .unwrap()
}

/// Whether `dn` is readable through `dir` within about 5 s.
async fn wait_for_user(dir: Arc<talaan_core::Directory>, dn: &'static str) -> bool {
    for _ in 0..50 {
        let d = dir.clone();
        let found = tokio::task::spawn_blocking(move || {
            let admin = talaan_core::Principal::Admin("cn=test".into());
            let filter = talaan_core::domain::filter::parse("(objectClass=*)").unwrap();
            d.search(&admin, dn, talaan_core::Scope::Base, &filter, &[], None)
                .map(|v| v.len())
        })
        .await
        .unwrap();
        if found == Ok(1) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// A member on its own thread and runtime. `stop` drops the runtime and every handle, so the same data
/// directory can be opened again: a restart.
struct Live {
    addr: SocketAddr,
    directory: Option<Arc<talaan_core::Directory>>,
    cluster: Option<Arc<talaan_raft::Cluster>>,
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn boot(cfg: Config) -> Live {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let run = server::start(&cfg).await.expect("start");
            let addr = run.raft_addr.expect("raft listener");
            let cluster = run.cluster.clone().expect("clustered");
            ready_tx
                .send((addr, run.directory.clone(), cluster))
                .unwrap();
            drop(run);
            // The wait runs on a blocking thread, so the runtime keeps serving until stop.
            tokio::task::spawn_blocking(move || {
                let _ = stop_rx.recv();
            })
            .await
            .unwrap();
        });
    });
    let (addr, directory, cluster) = ready_rx.recv().expect("member started");
    Live {
        addr,
        directory: Some(directory),
        cluster: Some(cluster),
        stop: Some(stop_tx),
        thread: Some(thread),
    }
}

impl Live {
    fn raft(&self) -> &talaan_raft::TalaanRaft {
        self.cluster
            .as_ref()
            .expect("running")
            .raft()
            .expect("started")
    }

    fn directory(&self) -> Arc<talaan_core::Directory> {
        self.directory.clone().expect("running")
    }

    fn access(&self) -> Arc<talaan_raft::Access> {
        self.cluster.as_ref().expect("running").access()
    }

    fn stop(&mut self) {
        self.cluster = None;
        self.directory = None;
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A client with the cluster secret and no member certificate, for the secret-mode routes.
fn secret_client(addr: SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(
            &std::fs::read(fixture("ca.pem")).unwrap(),
        )
        .unwrap()])
        .resolve("localhost", addr)
        .build()
        .unwrap()
}

/// `PUT /raft/members/{id}/spki`, the request `talaan cluster rebind <id> --spki <pin>` sends. Returns the
/// HTTP status.
async fn rebind(addr: SocketAddr, id: u64, pin: &str) -> reqwest::StatusCode {
    secret_client(addr)
        .put(url(addr.port(), &format!("/raft/members/{id}/spki")))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({ "spki": pin }))
        .send()
        .await
        .unwrap()
        .status()
}

/// Waits until `raft`'s record for every `(id, pin)` carries that pin.
async fn wait_for_pins(raft: &talaan_raft::TalaanRaft, want: &[(u64, &str)]) -> bool {
    for _ in 0..50 {
        let st = talaan_raft::status(raft);
        if want
            .iter()
            .all(|(id, pin)| st.members.get(id).and_then(|m| m.spki.as_deref()) == Some(*pin))
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// Two founding members in `mode`. Member 1 leads; a write on the leader replicates to member 2 over TLS,
/// and a write on member 2 is forwarded to the leader. Returns what each member saw on the Raft routes.
#[cfg(feature = "test-hooks")]
async fn two_members(mode: &str) -> (Vec<(String, bool)>, Vec<(String, bool)>) {
    trace_log();
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let (seen1, opts1) = recording();
    let (seen2, opts2) = recording();
    // Member 2 first: the founder asks every member whether a cluster exists, and needs the answers.
    let two = server::start_with(&config_as(d2.path(), 2, &members, mode), &opts2)
        .await
        .expect("member 2");
    let one = server::start_with(&config_as(d1.path(), 1, &members, mode), &opts1)
        .await
        .expect("member 1");
    let cl = one.cluster.clone().expect("clustered");
    let cl2 = two.cluster.clone().expect("clustered");
    let since = std::time::Instant::now();
    wait_for_leader_timed(
        &[
            (1, cl.raft().expect("started")),
            (2, cl2.raft().expect("started")),
        ],
        since,
    )
    .await;

    let ann = "uid=ann,ou=people,dc=example,dc=org";
    let wrote = add_user(one.directory.clone(), ann, "ann").await;
    assert!(wrote.is_ok(), "the leader accepts the write: {wrote:?}");

    // Member 2 sees the entry through the log.
    let follower = two.directory.clone();
    let mut seen_ann = false;
    for _ in 0..100 {
        let f = follower.clone();
        let found = tokio::task::spawn_blocking(move || {
            let admin = talaan_core::Principal::Admin("cn=test".into());
            let filter = talaan_core::domain::filter::parse("(objectClass=*)").unwrap();
            f.search(&admin, ann, talaan_core::Scope::Base, &filter, &[], None)
                .map(|v| v.len())
        })
        .await
        .unwrap();
        if found == Ok(1) {
            seen_ann = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen_ann, "member 2 never received the write");
    if mode == "certs" {
        // No bearer and no member certificate: the TLS listener answers the handshake with a
        // CertificateRequired alert, so no request reaches a route.
        let anonymous = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(
                &std::fs::read(fixture("ca.pem")).unwrap(),
            )
            .unwrap()])
            .resolve("localhost", SocketAddr::new(loopback(), members[0].1))
            .build()
            .unwrap();
        let refused = anonymous
            .get(url(members[0].1, "/raft/status"))
            .send()
            .await;
        let err = format!(
            "{:?}",
            refused.expect_err("no member certificate got a response")
        );
        // The alert can surface as a reset instead, depending on the platform's TLS timing.
        assert!(
            [
                "CertificateRequired",
                "reset",
                "aborted",
                "BrokenPipe",
                "10054"
            ]
            .iter()
            .any(|k| err.contains(k)),
            "{err}"
        );
    }

    // A write on the follower goes to the leader (/raft/forward on member 1).
    let bob = add_user(
        two.directory.clone(),
        "uid=bob,ou=people,dc=example,dc=org",
        "bob",
    )
    .await;
    assert!(bob.is_ok(), "the follower forwards the write: {bob:?}");

    let heads1 = seen1.lock().unwrap().clone();
    let heads2 = seen2.lock().unwrap().clone();
    (heads1, heads2)
}

/// The Raft requests that carry cluster traffic: append, vote, prevote and forward.
#[cfg(feature = "test-hooks")]
fn cluster_requests(heads: &[(String, bool)]) -> Vec<(String, bool)> {
    heads
        .iter()
        .filter(|(p, _)| {
            matches!(
                p.as_str(),
                "/raft/append" | "/raft/vote" | "/raft/prevote" | "/raft/forward"
            )
        })
        .cloned()
        .collect()
}

/// Member 2 must have been asked for a vote or a prevote by member 1 while electing it.
#[cfg(feature = "test-hooks")]
fn assert_election_traffic(heads1: &[(String, bool)], heads2: &[(String, bool)]) {
    assert!(
        heads2
            .iter()
            .any(|(p, _)| p == "/raft/vote" || p == "/raft/prevote"),
        "no vote or prevote reached member 2: {heads1:?} / {heads2:?}"
    );
}

/// In certificate mode the member certificate is the only credential: no cluster request carries an
/// Authorization header, and the replication and the forward still happen over TLS.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn two_members_replicate_over_certificates() {
    let _serial = SERIAL.lock().await;
    let (heads1, heads2) = two_members("certs").await;
    assert!(
        heads2.iter().any(|(p, _)| p == "/raft/append"),
        "no append reached member 2: {heads2:?}"
    );
    assert!(
        heads1.iter().any(|(p, _)| p == "/raft/forward"),
        "no forward reached the leader: {heads1:?}"
    );
    assert_election_traffic(&heads1, &heads2);
    for (path, auth) in cluster_requests(&heads1)
        .into_iter()
        .chain(cluster_requests(&heads2))
    {
        assert!(!auth, "certs mode sent an Authorization header on {path}");
    }
}

/// In `both` the cluster secret still travels as a bearer on the cluster requests.
#[cfg(feature = "test-hooks")]
#[tokio::test]
async fn two_members_replicate_in_both_mode_with_the_secret() {
    let _serial = SERIAL.lock().await;
    let (heads1, heads2) = two_members("both").await;
    assert!(
        heads2.iter().any(|(p, _)| p == "/raft/append"),
        "no append reached member 2: {heads2:?}"
    );
    assert_election_traffic(&heads1, &heads2);
    for (path, auth) in cluster_requests(&heads1)
        .into_iter()
        .chain(cluster_requests(&heads2))
    {
        assert!(auth, "both mode sent no Authorization header on {path}");
    }
}

const ANN: &str = "uid=ann,ou=people,dc=example,dc=org";

/// Rebind round trip: bind each member's key pin through the rebind route while both run in secret mode,
/// stop both, restart them on the same data directories in certificate mode. Replication still works, no
/// admission used a missing pin, and a different key for member 2's id is refused on the Raft routes.
#[tokio::test]
async fn rebind_round_trip_then_certificate_only() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let port1 = members[0].1;
    let mut two = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut one = boot(config_as(d1.path(), 1, &members, "secret"));
    wait_for_leader_timed(
        &[(1, one.raft()), (2, two.raft())],
        std::time::Instant::now(),
    )
    .await;

    let (m1, p2) = (pki().m1_pin.as_str(), pki().p2_pin.as_str());
    assert_eq!(rebind(one.addr, 1, m1).await, 200, "rebind member 1");
    assert_eq!(rebind(one.addr, 2, p2).await, 200, "rebind member 2");
    for raft in [one.raft(), two.raft()] {
        assert!(
            wait_for_pins(raft, &[(1, m1), (2, p2)]).await,
            "the pins did not reach every member's record"
        );
    }

    // Stop everything, then switch both members to certificate mode on the same data.
    two.stop();
    one.stop();
    let one = boot(config_as(d1.path(), 1, &members, "certs"));
    let two = boot(config_as(d2.path(), 2, &members, "certs"));
    wait_for_leader_timed(
        &[(1, one.raft()), (2, two.raft())],
        std::time::Instant::now(),
    )
    .await;

    assert!(add_user(one.directory(), ANN, "ann").await.is_ok());
    assert!(
        wait_for_user(two.directory(), ANN).await,
        "member 2 never received the write after the switch"
    );

    // Member 2's own certificate (its bound key) is admitted; a different key for member 2's id is refused.
    let ok = client(one.addr, "p2-chain.pem", "p2.key")
        .get(url(port1, "/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200, "the bound key was refused");
    let other = client(one.addr, "m2b-chain.pem", "m2b.key")
        .get(url(port1, "/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        other.status(),
        403,
        "a different key for member 2's id was admitted"
    );

    assert_eq!(
        one.access().unbound_admissions(),
        0,
        "member 1 admitted an unbound key"
    );
    assert_eq!(
        two.access().unbound_admissions(),
        0,
        "member 2 admitted an unbound key"
    );
}

/// Certificate mode before any membership is committed: a valid member certificate for an id that
/// `[cluster.members]` does not list is refused on a Raft route, while a listed id is answered.
#[tokio::test]
async fn certificate_mode_refuses_an_unlisted_id_before_membership_commits() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let members = [(1, free_port()), (2, free_port())];
    let port2 = members[1].1;
    // Member 2 is not the founder, and member 1 is not running: no membership reaches this member's log.
    let node = boot(config_as(dir.path(), 2, &members, "certs"));
    let listed = client(node.addr, "m1-chain.pem", "m1.key")
        .get(url(port2, "/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        listed.status(),
        200,
        "a listed member was refused before commit"
    );
    let unlisted = client(node.addr, "m3-chain.pem", "m3.key")
        .get(url(port2, "/raft/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unlisted.status(),
        403,
        "an unlisted id was admitted before commit"
    );
    let st = talaan_raft::status(node.raft());
    assert!(
        st.members.is_empty(),
        "a membership was committed: {:?}",
        st.members
    );
}

/// Mixed modes, recorded as observed: member `switched` is restarted in certificate mode while the other
/// keeps running in secret mode. Returns the leader seen and one line per write attempt (each way), with
/// the error text when the write is refused.
async fn mixed_switch(switched: u64) -> (Option<u64>, Vec<String>) {
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut two = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut one = boot(config_as(d1.path(), 1, &members, "secret"));
    wait_for_leader_timed(
        &[(1, one.raft()), (2, two.raft())],
        std::time::Instant::now(),
    )
    .await;
    let (m1, p2) = (pki().m1_pin.as_str(), pki().p2_pin.as_str());
    assert_eq!(rebind(one.addr, 1, m1).await, 200);
    assert_eq!(rebind(one.addr, 2, p2).await, 200);
    assert!(wait_for_pins(two.raft(), &[(1, m1), (2, p2)]).await);

    // Restart the switched member in certificate mode; the other stays in secret mode.
    if switched == 1 {
        one.stop();
        one = boot(config_as(d1.path(), 1, &members, "certs"));
    } else {
        two.stop();
        two = boot(config_as(d2.path(), 2, &members, "certs"));
    }
    // Who leads, after up to 10 s.
    let mut leader = None;
    for _ in 0..100 {
        leader = talaan_raft::status(one.raft())
            .leader
            .or(talaan_raft::status(two.raft()).leader);
        if leader.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // One write through each side, and whether the other side reads it.
    let mut lines = Vec::new();
    let (secret_dir, switched_dir) = if switched == 1 {
        (two.directory(), one.directory())
    } else {
        (one.directory(), two.directory())
    };
    let secret_write = add_user(secret_dir.clone(), ANN, "ann").await;
    lines.push(format!("write via the secret member: {secret_write:?}"));
    if secret_write.is_ok() {
        lines.push(format!(
            "  read on the certs member: {}",
            wait_for_user(switched_dir.clone(), ANN).await
        ));
    }
    let certs_write = add_user(switched_dir, "uid=bob,ou=people,dc=example,dc=org", "bob").await;
    lines.push(format!("write via the certs member: {certs_write:?}"));
    if certs_write.is_ok() {
        lines.push(format!(
            "  read on the secret member: {}",
            wait_for_user(secret_dir, "uid=bob,ou=people,dc=example,dc=org").await
        ));
    }
    (leader, lines)
}

/// Member 2 switched first (rolling): member 1 still in secret mode. Records what happens, then asserts it.
#[tokio::test]
async fn mixed_modes_member_two_switched_first() {
    let _serial = SERIAL.lock().await;
    let (leader, lines) = mixed_switch(2).await;
    eprintln!(
        "mixed (member 2 certs, member 1 secret): leader {leader:?}\n  {}",
        lines.join("\n  ")
    );
    assert!(
        !lines.iter().any(|l| l.contains("Ok(")),
        "the mixed pair now accepts a write; update the upgrade notes: {lines:?}"
    );
}

/// Member 1 switched first (rolling): member 2 still in secret mode. Records what happens, then asserts it.
#[tokio::test]
async fn mixed_modes_member_one_switched_first() {
    let _serial = SERIAL.lock().await;
    let (leader, lines) = mixed_switch(1).await;
    eprintln!(
        "mixed (member 1 certs, member 2 secret): leader {leader:?}\n  {}",
        lines.join("\n  ")
    );
    assert!(
        !lines.iter().any(|l| l.contains("Ok(")),
        "the mixed pair now accepts a write; update the upgrade notes: {lines:?}"
    );
}

/// `talaan cluster add --spki` with a malformed pin is refused by the client before any request is sent.
#[test]
fn cluster_add_refuses_a_malformed_pin_before_sending() {
    let dir = tempfile::tempdir().unwrap();
    let _ = config_as(dir.path(), 1, &[(1, free_port())], "certs");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_talaan"))
        .arg("--config")
        .arg(dir.path().join("talaan.toml"))
        .args([
            "cluster",
            "add",
            "3",
            "--raft-url",
            "https://localhost:1",
            "--ldap-url",
            "ldap://localhost:1",
            "--api-url",
            "http://localhost:1",
            "--spki",
            "sha256/short",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "a malformed pin was accepted");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("not a sha256/<base64> pin"), "{err}");
}

async fn readyz(addr: SocketAddr) -> (reqwest::StatusCode, String) {
    let r = reqwest::Client::new()
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    (r.status(), r.text().await.unwrap())
}

/// `/readyz` on a clustered member: 503 while no leader is known (member 2 alone, two voters), then 200
/// once member 1 joins and the pair replicates. Forcing a member "behind" is not cheap here, so that
/// branch is not asserted.
#[tokio::test]
async fn readyz_waits_for_a_leader_then_for_replication() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let two = server::start_with(
        &config_as(d2.path(), 2, &members, "certs"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 2");
    let http2 = two.http_addr.expect("http");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (status, reason) = readyz(http2).await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE, "{reason}");

    let one = server::start_with(
        &config_as(d1.path(), 1, &members, "certs"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 1");
    let http1 = one.http_addr.expect("http");
    let mut last = String::new();
    for _ in 0..200 {
        let (status, reason) = readyz(http2).await;
        if status == reqwest::StatusCode::OK {
            // Member 1 may still be applying its own term (as leader) or catching up: poll it too.
            let (s1, r1) = readyz(http1).await;
            if s1 == reqwest::StatusCode::OK {
                return;
            }
            last = format!("member 1: {r1}");
        } else {
            last = reason;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the members never both became ready: {last}");
}

/// In this release no member of a two-member cluster runs a compactor (`Cluster::with_compactor` is not
/// wired while `ops::CLUSTER_COMPACTION` is off), and `GET /raft/compaction` says so on the Raft listener.
#[tokio::test]
async fn no_member_runs_a_compactor_in_this_release() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let two = server::start_with(
        &config_as(d2.path(), 2, &members, "secret"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 2");
    let one = server::start_with(
        &config_as(d1.path(), 1, &members, "secret"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 1");
    for (run, port) in [(&one, members[0].1), (&two, members[1].1)] {
        let cl = run.cluster.as_ref().expect("clustered");
        assert!(!cl.access().compacts(), "member {port} runs a compactor");
        let addr = run.raft_addr.expect("raft listener");
        let on: bool = secret_client(addr)
            .get(url(port, "/raft/compaction"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(!on, "GET /raft/compaction on member {port} is true");
    }
}

/// A `'static` string for the test helpers that take one.
fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// POST `body` to `/raft/compact` on the raft listener at `addr`, with `bearer` if given.
async fn compact_post(
    addr: SocketAddr,
    bearer: Option<&str>,
    body: serde_json::Value,
) -> (reqwest::StatusCode, String) {
    let mut req = secret_client(addr)
        .post(url(addr.port(), "/raft/compact"))
        .json(&body);
    if let Some(b) = bearer {
        req = req.bearer_auth(b);
    }
    let r = req.send().await.unwrap();
    (r.status(), r.text().await.unwrap())
}

/// The member of `nodes` that leads, once one is elected.
async fn leader_of(nodes: [&Live; 2]) -> usize {
    for _ in 0..200 {
        for (i, n) in nodes.iter().enumerate() {
            if talaan_raft::status(n.raft()).leader == Some(i as u64 + 1) {
                return i;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no leader was elected");
}

/// `POST /raft/compact` is secret-only, and while cluster compaction is off it is a permanent 403 with the
/// refusal text on every member: no or a wrong bearer is 401 first, then the refusal on the leader and on
/// a follower alike (no 409, no retry).
#[tokio::test]
async fn compaction_route_is_secret_only_and_refused_on_every_member() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let (lead, follow) = if leader == 0 { (&m1, &m2) } else { (&m2, &m1) };
    let body = serde_json::json!({ "before": 1 });

    let (s, _) = compact_post(lead.addr, None, body.clone()).await;
    assert_eq!(s, reqwest::StatusCode::UNAUTHORIZED, "no bearer");
    let (s, _) = compact_post(lead.addr, Some("wrong-secret"), body.clone()).await;
    assert_eq!(s, reqwest::StatusCode::UNAUTHORIZED, "wrong bearer");

    for (label, addr) in [("leader", lead.addr), ("follower", follow.addr)] {
        let (s, text) = compact_post(addr, Some(SECRET), body.clone()).await;
        assert_eq!(s, reqwest::StatusCode::FORBIDDEN, "{label}: {text}");
        assert!(
            text.contains("cluster compaction is not available in this release"),
            "{label}: {text}"
        );
    }

    m1.stop();
    m2.stop();
}

/// On the certificate listener the route is refused (403) before the bearer is read, the same as
/// membership changes.
#[tokio::test]
async fn compaction_route_refused_on_the_certificate_listener() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let members = [(1, free_port()), (2, free_port())];
    let port2 = members[1].1;
    // Member 2 is not the founder, so it starts alone (member 1 is not running).
    let node = server::start_with(
        &config_as(dir.path(), 2, &members, "certs"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 2");
    let addr = node.raft_addr.expect("raft listener");
    let r = client(addr, "m1-chain.pem", "m1.key")
        .post(url(port2, "/raft/compact"))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({ "before": 1 }))
        .send()
        .await
        .unwrap();
    let (s, text) = (r.status(), r.text().await.unwrap());
    assert_eq!(s, reqwest::StatusCode::FORBIDDEN, "{text}");
}

/// `n` users, numbered from `from`, written through the directory.
async fn write_users(dir: Arc<talaan_core::Directory>, from: usize, n: usize) {
    for i in from..from + n {
        let dn = leak(format!("uid=w{i},ou=people,dc=example,dc=org"));
        add_user(dir.clone(), dn, leak(format!("w{i}")))
            .await
            .expect("write");
    }
}

/// A cluster of two in secret mode: N writes, then a cut by sequence and one by time, each run to done.
/// Afterwards every member has scanned to the cut, and history below it is refused while the present
/// reads whole.
#[tokio::test]
#[ignore = "cluster compaction is off in this release: the route refuses every window; re-enable with ops::CLUSTER_COMPACTION"]
async fn compaction_cuts_every_member_and_refuses_history_below_it() {
    use talaan_core::EntryStore;
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let (lead, follow) = if leader == 0 { (&m1, &m2) } else { (&m2, &m1) };
    let dir = lead.directory();
    write_users(dir.clone(), 0, 10).await;
    let h1 = dir.store().head().unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let t_mid = std::time::SystemTime::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    write_users(dir.clone(), 10, 10).await;
    let h2 = dir.store().head().unwrap();
    assert!(h2 > h1, "the second batch wrote events");

    // By time: the leader resolves it to the seq at that time plus one, once. The version gate waits for
    // the first release poll (10 s) to see the peer's compactor, so retry while it is refused.
    let t_text = humantime::format_rfc3339_millis(t_mid).to_string();
    let (mut s, mut text) = (reqwest::StatusCode::UNPROCESSABLE_ENTITY, String::new());
    for _ in 0..60 {
        (s, text) = compact_post(
            lead.addr,
            Some(SECRET),
            serde_json::json!({ "before": t_text }),
        )
        .await;
        if s != reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(s, reqwest::StatusCode::OK, "{text}");
    let r: serde_json::Value = serde_json::from_str(&text).unwrap();
    let cut = r["before"].as_u64().expect("the resolved cut");
    assert_eq!(
        cut,
        h1 + 1,
        "time resolved to the seq before it, plus one: {text}"
    );
    assert_eq!(r["done"], true, "{text}");
    assert_eq!(r["scanned"], cut, "{text}");

    // A later call by seq does not move the cut once it is done.
    let (s, text) = compact_post(
        lead.addr,
        Some(SECRET),
        serde_json::json!({ "before": cut }),
    )
    .await;
    assert_eq!(s, reqwest::StatusCode::OK, "{text}");

    // The follower applies the same cut from the log.
    let target = talaan_raft::status(lead.raft()).last_applied.unwrap();
    for _ in 0..100 {
        if talaan_raft::status(follow.raft()).last_applied >= Some(target) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(dir);
    m1.stop();
    m2.stop();

    for (d, label) in [(d1.path(), "member 1"), (d2.path(), "member 2")] {
        let store = talaan_store_redb::RedbStore::open(&d.join("talaan.redb")).unwrap();
        assert_eq!(store.compacted_scanned().unwrap(), cut, "{label} scanned");
        let below = store.entries_at(cut - 1);
        assert!(
            below.as_ref().is_err_and(|e| e.0.starts_with("compacted:")),
            "{label}: history below the cut is refused: {below:?}"
        );
        assert!(
            store.entries_at(cut).is_ok(),
            "{label}: the cut itself reads"
        );
        assert!(
            store.entries_at(h2).is_ok(),
            "{label}: the present reads whole"
        );
    }
}

/// The CLI's window call against a follower follows the 409 to the leader once and returns the
/// leader's answer, with the cut resolved.
#[tokio::test]
#[ignore = "cluster compaction is off in this release: the route refuses every window; re-enable with ops::CLUSTER_COMPACTION"]
async fn compact_window_follows_the_leader() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let follow_port = if leader == 0 {
        members[1].1
    } else {
        members[0].1
    };
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let base = format!("https://localhost:{follow_port}");
    // Retried while the version gate waits for the first release poll, as the CLI does.
    let mut attempt = 0;
    let configured = [members[0].1, members[1].1].map(|p| format!("https://localhost:{p}"));
    let reply = loop {
        match talaan::ops::compact_window(
            &base,
            SECRET,
            Some(&ca),
            &serde_json::json!(1),
            &configured,
        )
        .await
        {
            Ok(r) => break r,
            Err(e) if attempt < 60 && !matches!(e, talaan::ops::WindowError::Fatal(_)) => {
                attempt += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => panic!("{}", e.message()),
        }
    };
    assert!(reply.done, "a cut of seq 1 is one window");
    assert_eq!(reply.before, 1);
    let e = talaan::ops::compact_window(
        &base,
        "wrong-secret",
        Some(&ca),
        &serde_json::json!(1),
        &configured,
    )
    .await
    .expect_err("a wrong secret is refused");
    assert!(
        matches!(e, talaan::ops::WindowError::Fatal(_)),
        "not retried: {}",
        e.message()
    );
    m1.stop();
    m2.stop();
}

/// Writes `n` organizational units from `from`: one event each, and no password to hash.
async fn write_ous(dir: Arc<talaan_core::Directory>, from: usize, n: usize) {
    tokio::task::spawn_blocking(move || {
        let admin = talaan_core::Principal::Admin("cn=test".into());
        for i in from..from + n {
            let dn = format!("ou=bulk{i},dc=example,dc=org");
            // The leader may still be catching up after its election: retry a refused write.
            let mut last = String::new();
            let ok = (0..200).any(|_| {
                let e = talaan_core::Entry::new(&dn)
                    .with("objectClass", &["organizationalUnit"])
                    .with("ou", &[&format!("bulk{i}")]);
                match dir.add(&admin, e) {
                    Ok(_) => true,
                    Err(err) => {
                        last = format!("{err:?}");
                        std::thread::sleep(Duration::from_millis(100));
                        false
                    }
                }
            });
            assert!(ok, "write {i}: {last}");
        }
    })
    .await
    .unwrap();
}

/// The CLI's window loop against the leader, from a cut above head: the reply names head + 1 at
/// the first call, the run takes at least two windows (more than 1000 events), and events written
/// between windows survive the cut.
#[tokio::test]
#[ignore = "cluster compaction is off in this release: the route refuses every window; re-enable with ops::CLUSTER_COMPACTION"]
async fn multi_window_run_clamps_once_and_keeps_later_writes() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let lead = if leader == 0 { &m1 } else { &m2 };
    let dir = lead.directory();
    write_ous(dir.clone(), 0, 1100).await;
    let head1 = dir.store().head().unwrap();
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let configured = [members[0].1, members[1].1].map(|p| format!("https://localhost:{p}"));
    let base = format!("https://localhost:{}", lead.addr.port());

    let mut cut = serde_json::json!(head1 + 1_000_000);
    let (mut windows, mut first) = (0u32, None);
    let mut survivors = Vec::new();
    let mut survivor_dns = Vec::new();
    let mut waits = 0u32;
    let final_cut = loop {
        let r = match talaan::ops::compact_window(&base, SECRET, Some(&ca), &cut, &configured).await
        {
            Ok(r) => r,
            Err(e) if !matches!(e, talaan::ops::WindowError::Fatal(_)) => {
                waits += 1;
                assert!(waits < 60, "still refused after 60 s: {}", e.message());
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Err(e) => panic!("{}", e.message()),
        };
        first.get_or_insert(r.before);
        cut = serde_json::json!(r.before);
        windows += 1;
        assert!(windows < 20, "the run did not finish");
        if windows == 1 {
            // Written after the first window, above the cut: they must survive it.
            write_ous(dir.clone(), 9000, 5).await;
            let h = dir.store().head().unwrap();
            survivors = (h - 4..=h).collect();
            survivor_dns = (9000..9005)
                .map(|i| format!("ou=bulk{i},dc=example,dc=org"))
                .collect();
        }
        if r.done {
            break r.before;
        }
    };
    assert_eq!(
        first,
        Some(head1 + 1),
        "the first reply names head + 1, not the requested cut"
    );
    assert_eq!(final_cut, head1 + 1);
    assert!(
        windows >= 2,
        "{windows} window(s) for more than 1000 events"
    );
    let store = dir.store();
    let present = store.entries_at(store.head().unwrap()).unwrap();
    for dn in &survivor_dns {
        assert!(
            present.iter().any(|e| &e.dn == dn),
            "{dn}, written after the first window, is gone"
        );
    }
    for seq in survivors {
        store
            .entries_at(seq)
            .expect("a later write reads, not refused");
    }
    m1.stop();
    m2.stop();
}

/// The certificate listener refuses the route in `both` mode too (a member certificate, then no
/// route runs).
#[tokio::test]
async fn compaction_route_refused_on_the_certificate_listener_in_both_mode() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let members = [(1, free_port()), (2, free_port())];
    let port2 = members[1].1;
    let node = server::start_with(
        &config_as(dir.path(), 2, &members, "both"),
        &server::StartOptions::default(),
    )
    .await
    .expect("member 2");
    let addr = node.raft_addr.expect("raft listener");
    let r = client(addr, "m1-chain.pem", "m1.key")
        .post(url(port2, "/raft/compact"))
        .bearer_auth(SECRET)
        .json(&serde_json::json!({ "before": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
}

/// A wrong bearer with an oversized body is refused 401 before the body is read (not 413).
#[tokio::test]
async fn wrong_bearer_with_an_oversized_body_is_401() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let lead = if leader == 0 { &m1 } else { &m2 };
    let big = serde_json::json!({ "before": "x".repeat(100_000) });
    let (s, _) = compact_post(lead.addr, Some("wrong-secret"), big).await;
    assert_eq!(s, reqwest::StatusCode::UNAUTHORIZED);
    m1.stop();
    m2.stop();
}

/// An unlisted leader hint is refused and never contacted: a follower that names an address outside
/// `[cluster.members]` (here a bound listener that counts connections) gets no request.
#[tokio::test]
async fn an_unlisted_leader_hint_is_refused_and_never_contacted() {
    let _serial = SERIAL.lock().await;
    let decoy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    decoy.set_nonblocking(true).unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let fake = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_port = fake.local_addr().unwrap().port();
    let hint = format!(
        r#"{{"NotLeader":{{"raft_url":"https://localhost:{decoy_port}","ldap_url":"ldap://x","api_url":"http://x","spki":null}}}}"#
    );
    // A plain-HTTP follower that answers every request with 409 and the hint.
    std::thread::spawn(move || {
        for stream in fake.incoming().flatten() {
            let mut s = stream;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = std::io::Read::read(&mut s, &mut tmp).unwrap_or(0);
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length: ")
                                .or_else(|| l.strip_prefix("Content-Length: "))
                        })
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{hint}",
                hint.len()
            );
            let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
        }
    });
    let base = format!("http://127.0.0.1:{fake_port}");
    let configured = vec![format!("http://127.0.0.1:{fake_port}")];
    let err = talaan::ops::compact_window(&base, SECRET, None, &serde_json::json!(1), &configured)
        .await
        .expect_err("an unlisted hint is refused");
    assert!(
        matches!(err, talaan::ops::WindowError::Fatal(_)),
        "not retried: {err:?}"
    );
    assert!(
        err.message()
            .contains("neither a configured nor a committed cluster member")
            && err.message().contains(&decoy_port.to_string()),
        "{}",
        err.message()
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        matches!(decoy.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the unlisted hint was contacted"
    );
}

/// A joiner has no configured members to follow from: pointed at a follower with an empty allow-list,
/// the 409 hint to the leader is followed because the leader is in the committed membership the
/// follower reports.
#[tokio::test]
#[ignore = "cluster compaction is off in this release: the route refuses every window; re-enable with ops::CLUSTER_COMPACTION"]
async fn a_joiner_with_no_configured_members_follows_the_hint_from_committed_membership() {
    let _serial = SERIAL.lock().await;
    let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let members = [(1, free_port()), (2, free_port())];
    let mut m2 = boot(config_as(d2.path(), 2, &members, "secret"));
    let mut m1 = boot(config_as(d1.path(), 1, &members, "secret"));
    let leader = leader_of([&m1, &m2]).await;
    let follower = if leader == 0 { &m2 } else { &m1 };
    let ca = std::fs::read(fixture("ca.pem")).unwrap();
    let base = format!("https://localhost:{}", follower.addr.port());
    let mut waits = 0u32;
    let reply = loop {
        match talaan::ops::compact_window(&base, SECRET, Some(&ca), &serde_json::json!(1), &[])
            .await
        {
            Ok(r) => break r,
            Err(e) if !matches!(e, talaan::ops::WindowError::Fatal(_)) => {
                waits += 1;
                assert!(waits < 60, "still refused after 60 s: {}", e.message());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => panic!("the hint was not followed: {}", e.message()),
        }
    };
    assert!(reply.done);
    m1.stop();
    m2.stop();
}
