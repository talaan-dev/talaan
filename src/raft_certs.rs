//! Certificate mode for Raft (`cluster.auth` = both or certs; design 2.4, 2.9, 3.1, 3.3, 4.4).
//!
//! The Raft listener accepts TLS only, and requires a member certificate chained to a pinned
//! intermediate. Each connection's identity (from `talaan_raft::tls::peer_identity`) becomes a request
//! extension, which the talaan-raft routers check for revocation and expiry before any handler runs.
//! Plain HTTP never reaches these routes: the config refuses every layout that would serve them so.

use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::serve::{IncomingStream, Listener};
use base64::Engine;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use talaan_raft::tls::{PeerIdentity, peer_identity};
use tokio::net::{TcpListener, TcpStream};
use x509_parser::prelude::{FromDer, X509Certificate};

type ServerStream = tokio_rustls::server::TlsStream<TcpStream>;

/// Where a request on the Raft listener came from, and the member its client certificate names.
/// `identity` is an error when the certificate names no member; such a request is refused.
#[derive(Clone, Debug)]
pub struct RaftPeer {
    pub addr: SocketAddr,
    pub identity: Result<PeerIdentity, String>,
}

impl<'a> Connected<IncomingStream<'a, RaftListener>> for RaftPeer {
    fn connect_info(s: IncomingStream<'a, RaftListener>) -> Self {
        s.remote_addr().clone()
    }
}

/// TLS on the Raft port: handshakes run in their own tasks (10 s limit, at most `cap` in flight), and
/// each completed connection carries the identity of its client certificate.
pub struct RaftListener {
    local: SocketAddr,
    rx: tokio::sync::mpsc::Receiver<(ServerStream, RaftPeer)>,
}

impl RaftListener {
    pub fn new(
        inner: TcpListener,
        acc: tokio_rustls::TlsAcceptor,
        cluster_id: String,
        cap: usize,
    ) -> std::io::Result<Self> {
        let local = inner.local_addr()?;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let limit = Arc::new(tokio::sync::Semaphore::new(cap));
        tokio::spawn(async move {
            loop {
                let (io, addr) = match inner.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(error = %e, "raft accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                // Over the cap: drop the connection rather than queue unbounded handshakes.
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    tracing::debug!(%addr, "too many raft handshakes; connection dropped");
                    continue;
                };
                let (tx, acc, id) = (tx.clone(), acc.clone(), cluster_id.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(Duration::from_secs(10), acc.accept(io)).await {
                        Ok(Ok(s)) => {
                            let identity = s
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|c| c.first())
                                .ok_or_else(|| "no client certificate".to_string())
                                .and_then(|leaf| peer_identity(&id, leaf));
                            let _ = tx.send((s, RaftPeer { addr, identity })).await;
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(%addr, error = %e, "raft TLS handshake failed")
                        }
                        Err(_) => tracing::debug!(%addr, "raft TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { local, rx })
    }
}

impl Listener for RaftListener {
    type Io = ServerStream;
    type Addr = RaftPeer;

    async fn accept(&mut self) -> (ServerStream, RaftPeer) {
        match self.rx.recv().await {
            Some(c) => c,
            // The accept task only stops with the runtime.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<RaftPeer> {
        Ok(RaftPeer {
            addr: self.local,
            identity: Err("the listener itself has no client".into()),
        })
    }
}

/// Serve `app` (the Raft routes) on `l` in the background. Every request gets its connection's
/// [`PeerIdentity`]; a connection whose certificate names no member gets 403 before any route.
pub fn serve(app: axum::Router, l: RaftListener) {
    // The last layer is outermost: identity runs first, then the membership guard.
    let app = app
        .layer(axum::middleware::from_fn(membership_guard))
        .layer(axum::middleware::from_fn(attach_identity));
    tokio::spawn(async move {
        let make = app.into_make_service_with_connect_info::<RaftPeer>();
        if let Err(e) = axum::serve(l, make).await {
            tracing::error!(error = %e, "raft server stopped");
        }
    });
}

/// Membership changes (add, remove, set addresses) need the cluster secret mode for now: operator
/// certificates, which would authorise them here, are not in this build. Until
/// then they are refused on the certificate listener. Plain `https://` raft URLs are required for a
/// joining or re-addressed member, and that check runs first.
async fn membership_guard(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let add = method == axum::http::Method::POST && path == "/raft/members";
    let addressed = path.starts_with("/raft/members/")
        && (method == axum::http::Method::PUT || method == axum::http::Method::DELETE);
    // Compaction is admin-only like membership: refused here before any body is read.
    if method == axum::http::Method::POST && path == "/raft/compact" {
        return (
            StatusCode::FORBIDDEN,
            "compaction needs cluster.auth = \"secret\" for now: operator certificates are not in this build",
        )
            .into_response();
    }
    if !add && !addressed {
        return next.run(req).await;
    }
    let (_, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if method != axum::http::Method::DELETE {
        let raft_url = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| {
                let m = if add { v.get("member")? } else { &v };
                m.get("raft_url")?.as_str().map(str::to_string)
            });
        if raft_url.is_some_and(|u| !u.starts_with("https://")) {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "raft_url must be https:// in certificate mode",
            )
                .into_response();
        }
    }
    (
        StatusCode::FORBIDDEN,
        "membership changes need cluster.auth = \"secret\" for now: operator certificates are not in this build",
    )
        .into_response()
}

async fn attach_identity(
    ConnectInfo(peer): ConnectInfo<RaftPeer>,
    mut req: Request,
    next: Next,
) -> Response {
    match peer.identity {
        Ok(id) => {
            req.extensions_mut().insert(id);
            next.run(req).await
        }
        Err(why) => {
            tracing::debug!(addr = %peer.addr, %why, "raft request refused: no member certificate");
            (
                StatusCode::FORBIDDEN,
                "client certificate does not name a cluster member",
            )
                .into_response()
        }
    }
}

/// The client verifier for member certificates: rustls checks the chain to the CA, then the
/// intermediate that signed the certificate must be one of the pinned member intermediates.
#[derive(Debug)]
struct MemberPins {
    inner: Arc<dyn ClientCertVerifier>,
    pins: Vec<String>,
}

impl ClientCertVerifier for MemberPins {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // The signer is chosen by signature, not by subject name: a presented intermediate counts only
        // if it is pinned and its key verifies the leaf. The chain is then built from that intermediate
        // alone, so a same-named certificate presented alongside it cannot stand in for it.
        for pinned in intermediates
            .iter()
            .filter(|c| pin_of(c.as_ref()).is_some_and(|p| self.pins.contains(&p)))
        {
            if !signed_by(end_entity.as_ref(), pinned.as_ref()) {
                continue;
            }
            if let Ok(ok) =
                self.inner
                    .verify_client_cert(end_entity, std::slice::from_ref(pinned), now)
            {
                return Ok(ok);
            }
        }
        Err(rustls::Error::General(
            "client certificate is not signed by a pinned member intermediate".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The TLS acceptor for the Raft listener in certificate mode: this member's certificate chain, and
/// clients that must present a member certificate from `ca` and a pinned intermediate.
pub fn acceptor(
    cert: &Path,
    key: &Path,
    ca: &Path,
    pins: &[String],
) -> Result<tokio_rustls::TlsAcceptor, String> {
    let chain = read_certs(cert)?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let mut roots = RootCertStore::empty();
    for c in read_certs(ca)? {
        roots.add(c).map_err(|e| format!("{}: {e}", ca.display()))?;
    }
    let inner = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| format!("raft client certificates: {e}"))?;
    let verifier = Arc::new(MemberPins {
        inner,
        pins: pins.to_vec(),
    });
    let cfg = talaan_raft::tls::server_config(chain, key, verifier)
        .map_err(|e| format!("raft TLS: {e}"))?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// How often a member asks the others for their release (design 2.11). Shorter than the age after
/// which a reading counts as unknown, so the gate never judges a stale one.
const RELEASE_POLL: Duration = Duration::from_secs(10);
const _: () = assert!(RELEASE_POLL.as_secs() < talaan_raft::RELEASE_MAX_AGE.as_secs());

/// How often the unpinned-admission warning may repeat while the count grows.
const UNBOUND_LOG_EVERY: Duration = Duration::from_secs(3600);

/// Ask the other members for their release every [`RELEASE_POLL`], in the background (design 2.11).
/// `client` comes from [`release_client`].
pub fn spawn_release_poll(
    raft: talaan_raft::TalaanRaft,
    access: Arc<talaan_raft::Access>,
    client: reqwest::Client,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RELEASE_POLL);
        let mut logged = 0;
        let mut last: Option<tokio::time::Instant> = None;
        loop {
            tick.tick().await;
            talaan_raft::poll_releases(&raft, &access, &client).await;
            // Admissions with no bound key (a record without a pin). Every heartbeat of such a member
            // counts, so log when the count grows, at most once per UNBOUND_LOG_EVERY.
            let unbound = access.unbound_admissions();
            if unbound > logged && last.is_none_or(|t| t.elapsed() >= UNBOUND_LOG_EVERY) {
                logged = unbound;
                last = Some(tokio::time::Instant::now());
                tracing::warn!(
                    unbound,
                    "certificate admissions of members without a pinned key so far; set each member's pin \
                     with `talaan cluster rebind` while cluster.auth = \"secret\""
                );
            }
        }
    });
}

/// This member's certificate chain and key as a client identity for outbound Raft traffic.
pub fn identity(cert: &Path, key: &Path) -> Result<reqwest::Identity, String> {
    let mut pem = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
    pem.extend(std::fs::read(key).map_err(|e| format!("{}: {e}", key.display()))?);
    reqwest::Identity::from_pem(&pem).map_err(|e| format!("raft client identity: {e}"))
}

/// The client that reads other members' releases: it trusts `ca` (the cluster CA, when set) and presents
/// `identity` when given. A certificate-mode listener asks for a client certificate at the handshake.
pub fn release_client(
    ca: Option<&[u8]>,
    identity: Option<reqwest::Identity>,
) -> Result<reqwest::Client, String> {
    talaan_raft::release_client_with_identity(ca, identity)
}

/// The `/raft/status` fields for the certificate mode (design 2.9, 4.4).
#[derive(Clone, Debug)]
pub struct StatusFields {
    /// `secret`, `both` or `certs`.
    pub mode: &'static str,
    /// The pinned member intermediates this member accepts.
    pub accepted_member_spki: Vec<String>,
    /// The pin of the intermediate that signed this member's own Raft certificate, when its file
    /// carries that intermediate.
    pub cert_issuer_spki: Option<String>,
}

/// Adds [`StatusFields`] to the `GET /raft/status` answer of `routes`. Other routes pass unchanged.
pub fn status_layer(routes: axum::Router, fields: StatusFields) -> axum::Router {
    routes.layer(axum::middleware::from_fn_with_state(
        Arc::new(fields),
        status_fields,
    ))
}

async fn status_fields(State(f): State<Arc<StatusFields>>, req: Request, next: Next) -> Response {
    let is_status = req.uri().path() == "/raft/status";
    let resp = next.run(req).await;
    if !is_status || !resp.status().is_success() {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Some(o) = v.as_object_mut() {
        o.insert("mode".into(), f.mode.into());
        o.insert(
            "accepted_member_spki".into(),
            serde_json::json!(f.accepted_member_spki),
        );
        o.insert(
            "cert_issuer_spki".into(),
            serde_json::json!(f.cert_issuer_spki),
        );
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(v.to_string()))
}

/// The pin of the certificate that signed this member's Raft certificate, when the file holds it. The
/// signer is the one whose key verifies the leaf, not the one that shares its subject name.
pub fn cert_issuer_pin(cert: &Path) -> Option<String> {
    let chain = read_certs(cert).ok()?;
    let (leaf, rest) = chain.split_first()?;
    rest.iter()
        .find(|c| signed_by(leaf.as_ref(), c.as_ref()))
        .and_then(|c| pin_of(c.as_ref()))
}

/// SPKI pins of the CA certificates committed under testdata/raft-e2e (`ca.pem`). Their private keys were
/// once committed to the repository, so a cluster anchored on one would accept anyone holding those keys.
pub const COMMITTED_TEST_ROOT_PINS: &[&str] = &[
    // testdata/raft-e2e/ca.pem (the root) and testdata/raft-e2e/int.pem (the intermediate).
    "sha256/VAlKl85czAtAxqdQJ4xCtFRxuYFAOQhbZd1CNCUwrU0=",
    "sha256/ti3gJHLbSbpgrEwfxQkad4vfmS1PeVn1Yga+DHPCJgI=",
];

/// Whether any certificate in `ca` (a bundle counts) is one of [`COMMITTED_TEST_ROOT_PINS`].
pub fn is_committed_test_root(ca: &Path) -> bool {
    read_certs(ca).is_ok_and(|certs| {
        certs
            .iter()
            .filter_map(|c| pin_of(c.as_ref()))
            .any(|p| COMMITTED_TEST_ROOT_PINS.contains(&p.as_str()))
    })
}

/// `sha256/<base64>` of a certificate's SubjectPublicKeyInfo.
pub fn pin_of(der: &[u8]) -> Option<String> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let digest = Sha256::digest(cert.public_key().raw);
    Some(format!(
        "sha256/{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    ))
}

/// Whether `issuer`'s key verifies the signature on `leaf`.
fn signed_by(leaf: &[u8], issuer: &[u8]) -> bool {
    match (
        X509Certificate::from_der(leaf),
        X509Certificate::from_der(issuer),
    ) {
        (Ok((_, leaf)), Ok((_, issuer))) => {
            leaf.verify_signature(Some(issuer.public_key())).is_ok()
        }
        _ => false,
    }
}

fn read_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate in it", path.display()));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, SanType,
    };

    const CLUSTER: &str = "6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10";

    /// A CA called `name`, signed by `parent` or self-signed: its certificate and an issuer to sign with.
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

    /// A member leaf for `member` signed by `issuer`.
    fn leaf(issuer: &Issuer<'_, KeyPair>, member: u32) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = vec![SanType::URI(
            format!("urn:talaan:{CLUSTER}:member:{member}")
                .try_into()
                .unwrap(),
        )];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        (p.signed_by(&key, issuer).unwrap(), key)
    }

    /// The root, the real member intermediate (pinned), and a rogue intermediate that shares its
    /// subject name but has its own key, both signed by the root.
    struct Chain {
        root: rcgen::Certificate,
        real: rcgen::Certificate,
        rogue: rcgen::Certificate,
        rogue_issuer: Issuer<'static, KeyPair>,
        real_issuer: Issuer<'static, KeyPair>,
    }

    fn chain() -> Chain {
        let (root, root_issuer) = ca("talaan raft test root", None);
        let name = "talaan raft test member intermediate";
        let (real, real_issuer) = ca(name, Some(&root_issuer));
        let (rogue, rogue_issuer) = ca(name, Some(&root_issuer));
        Chain {
            root,
            real,
            rogue,
            rogue_issuer,
            real_issuer,
        }
    }

    fn verifier(root: &rcgen::Certificate, pins: Vec<String>) -> MemberPins {
        let mut roots = RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        MemberPins {
            inner: WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap(),
            pins,
        }
    }

    #[test]
    fn a_same_named_rogue_intermediate_does_not_pass_the_pin() {
        let c = chain();
        let real_pin = pin_of(c.real.der()).unwrap();
        assert_ne!(real_pin, pin_of(c.rogue.der()).unwrap());
        let v = verifier(&c.root, vec![real_pin]);
        let now = UnixTime::now();

        let (via_real, _) = leaf(&c.real_issuer, 1);
        let (via_rogue, _) = leaf(&c.rogue_issuer, 2);
        let (real, rogue) = (c.real.der().clone(), c.rogue.der().clone());

        // The real, pinned intermediate verifies a leaf it signed, in either order.
        assert!(
            v.verify_client_cert(via_real.der(), std::slice::from_ref(&real), now)
                .is_ok()
        );
        assert!(
            v.verify_client_cert(via_real.der(), &[rogue.clone(), real.clone()], now)
                .is_ok()
        );
        // A leaf signed by the rogue intermediate is refused, whether the pinned one comes first or not.
        for presented in [
            vec![real.clone(), rogue.clone()],
            vec![rogue.clone(), real.clone()],
            vec![rogue.clone()],
        ] {
            assert!(
                v.verify_client_cert(via_rogue.der(), &presented, now)
                    .is_err(),
                "a leaf from the rogue intermediate was accepted with {} intermediates",
                presented.len()
            );
        }
    }

    #[test]
    fn cert_issuer_pin_reports_the_real_signer() {
        let c = chain();
        let (leaf_cert, _) = leaf(&c.real_issuer, 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.pem");
        // The rogue sits before the real signer and shares its name; the signature decides.
        let pem = format!("{}{}{}", leaf_cert.pem(), c.rogue.pem(), c.real.pem());
        std::fs::write(&path, pem).unwrap();
        assert_eq!(cert_issuer_pin(&path), pin_of(c.real.der()));
    }

    #[test]
    fn the_committed_test_roots_are_recognised_in_any_bundle_position() {
        let fixture = |f: &str| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/raft-e2e")
                .join(f)
        };
        let root = std::fs::read_to_string(fixture("ca.pem")).unwrap();
        let int = std::fs::read_to_string(fixture("int.pem")).unwrap();
        let (other, _) = ca("some other root", None);
        let dir = tempfile::tempdir().unwrap();
        let check = |name: &str, pem: String| {
            let p = dir.path().join(name);
            std::fs::write(&p, pem).unwrap();
            is_committed_test_root(&p)
        };
        assert!(check("root.pem", root.clone()));
        assert!(check("int.pem", int.clone()));
        // A bundle counts if any certificate in it is a committed test root, wherever it sits.
        assert!(check("root-second.pem", format!("{}{root}", other.pem())));
        assert!(check("int-second.pem", format!("{}{int}", other.pem())));
        assert!(!check("other.pem", other.pem()));
        assert!(!check(
            "bundle.pem",
            format!("{}{}", other.pem(), ca("third", None).0.pem())
        ));
    }

    /// The release client trusts the configured CA and no other roots: a TLS server whose certificate
    /// the CA signed answers the read through it, and the system roots refuse the same server.
    #[tokio::test]
    async fn release_reads_trust_the_configured_ca() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ca_cert, ca_issuer) = ca("release test root", None);
        let leaf_key = KeyPair::generate().unwrap();
        let params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let leaf = params.signed_by(&leaf_key, &ca_issuer).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let mut buf = [0u8; 4096];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                            .await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        let url = format!("https://127.0.0.1:{port}/raft/release");
        let trusted = release_client(Some(ca_cert.pem().as_bytes()), None).unwrap();
        assert!(
            trusted
                .get(&url)
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let system = release_client(None, None).unwrap();
        assert!(
            system.get(&url).send().await.is_err(),
            "the system roots accepted a test CA"
        );
    }
}
