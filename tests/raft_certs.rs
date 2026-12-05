//! Certificate mode against a real server (design 2.4, 5.0): one founding member serving its Raft
//! listener over TLS, with the test-only chain in testdata/raft-e2e. Covers: plain HTTP is refused,
//! a member certificate is answered with the mode and the pins, a certificate that names no member
//! or chains without a pinned intermediate is refused, and a revoked member is refused on the live
//! server. Several members are not covered: talaan-raft cannot send a client certificate yet.
#![cfg(all(feature = "raft", feature = "ldaps"))]

use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::time::Duration;
use talaan::config::{Config, is_spki_pin};
use talaan::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLUSTER: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";
const SECRET: &str = "cluster-secret-for-the-certificate-test-only-0123";
/// The pin of the test intermediate (testdata/raft-e2e/int.pem).
const PIN: &str = "sha256/ti3gJHLbSbpgrEwfxQkad4vfmS1PeVn1Yga+DHPCJgI=";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/raft-e2e")
        .join(name)
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The founding member (id 1) in certificate mode, its Raft listener on `port`.
fn config(dir: &Path, port: u16, mode: &str) -> Config {
    let toml = format!(
        r#"
data_dir = "{dir}"
admin_password = "long-enough-pass"
api_token = "{token}"

[ldap]
listen = "127.0.0.1:0"

[http]
listen = "127.0.0.1:0"

[cluster]
id = 1
secret = "{SECRET}"
raft_listen = "127.0.0.1:{port}"
raft_tls_cert = "{cert}"
raft_tls_key = "{key}"
raft_ca_file = "{ca}"
auth = "{mode}"
cluster_id = "{CLUSTER}"
member_intermediates = ["{PIN}"]

[cluster.members."1"]
raft_url = "https://localhost:{port}"
ldap_url = "ldap://localhost:3389"
api_url = "http://localhost:8080"
"#,
        dir = dir.display(),
        token = "x".repeat(32),
        cert = fixture("m1-chain.pem").display(),
        key = fixture("m1.key").display(),
        ca = fixture("ca.pem").display(),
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
    for _ in 0..100 {
        if talaan_raft::status(raft).state == "Leader" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the founding member never became leader");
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
    assert_eq!(st["accepted_member_spki"], serde_json::json!([PIN]));
    // The pin the server computes from its own chain equals the one openssl gives for the intermediate.
    assert_eq!(st["cert_issuer_spki"], PIN);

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
    assert!(is_spki_pin(PIN));
}
