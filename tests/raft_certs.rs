//! Certificate mode against a real server (design 2.4, 5.0): one founding member serving its Raft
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
use std::sync::OnceLock;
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
}

static PKI: OnceLock<Pki> = OnceLock::new();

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
        let pin = pin_of(int.der()).unwrap();
        Pki { dir, pin }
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

    // Directory calls block on the Raft runtime, so they run on blocking threads. The base entries
    // appear once the cluster has bootstrapped, so a write is retried until it is taken.
    let write =
        |dir: std::sync::Arc<talaan_core::Directory>, dn: &'static str, uid: &'static str| {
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
        };
    let ann = "uid=ann,ou=people,dc=example,dc=org";
    let wrote = write(one.directory.clone(), ann, "ann").await.unwrap();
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
    let bob = write(
        two.directory.clone(),
        "uid=bob,ou=people,dc=example,dc=org",
        "bob",
    )
    .await
    .unwrap();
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
