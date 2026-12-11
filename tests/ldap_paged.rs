//! LDAP paged results and as-of searches on the real redb store (talaan#63, core 0.4.24, store
//! 0.4.5): a history replay is bounded by the search time limit end to end, and a paged walk
//! keeps the page-1 snapshot across a write.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use ldap3_proto::LdapCodec;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::{
    LdapDerefAliases, LdapFilter, LdapMsg, LdapOp, LdapResultCode, LdapSearchRequest,
    LdapSearchScope,
};
use talaan::config::Config;
use talaan::server::{StartOptions, start_with};
use talaan_core::{AS_OF_CONTROL_OID, DirectoryEvent, Entry, EntryStore, EventKind, Principal};
use talaan_store_redb::RedbStore;
use tokio::net::TcpStream;
use tokio_util::codec::Framed;

const SUFFIX: &str = "dc=example,dc=org";
const ADMIN: &str = "cn=admin,dc=example,dc=org";

fn person(uid: &str, cn: &str) -> Entry {
    let dn = format!("uid={uid},{SUFFIX}");
    Entry::new(&dn)
        .with("objectClass", &["inetOrgPerson"])
        .with("uid", &[uid])
        .with("cn", &[cn])
        .with("sn", &["Test"])
}

/// Plants `events` (the first is an add, the rest modifications) straight into the store, before
/// the server opens it. Sequence numbers run from 1.
fn plant(data: &std::path::Path, people: &[&str], modifications: u64) {
    let s = RedbStore::open(&data.join("talaan.redb")).unwrap();
    let mut seq = 0;
    let mut push = |kind: EventKind, e: Entry| {
        seq += 1;
        let dn = e.dn.clone();
        s.import(&DirectoryEvent {
            seq,
            at_ms: seq,
            actor: ADMIN.into(),
            dn,
            kind,
            entry: Some(e),
            from: None,
        })
        .unwrap();
    };
    for uid in people {
        push(EventKind::Added, person(uid, uid));
    }
    for i in 0..modifications {
        push(EventKind::Modified, person(people[0], &format!("rev {i}")));
    }
}

async fn start(data: &std::path::Path, time_limit_ms: u64) -> talaan::server::Running {
    start_keyed(data, time_limit_ms, None).await
}

/// Like [`start`], with `ldap.paging_key_file` set to `key_file`.
async fn start_keyed(
    data: &std::path::Path,
    time_limit_ms: u64,
    key_file: Option<&std::path::Path>,
) -> talaan::server::Running {
    let text = format!(
        "suffix = \"{SUFFIX}\"\nadmin_password = \"long-enough-pass\"\n\
         [ldap]\nlisten = \"127.0.0.1:0\"\n[http]\nlisten = \"127.0.0.1:0\"\n\
         [limits]\nsearch_time_limit_ms = {time_limit_ms}\n\
         [[acl]]\nsubtree = \"{SUFFIX}\"\nwho = \"anonymous\"\nallow = [\"read\"]\n"
    );
    let mut cfg: Config = toml::from_str(&text).unwrap();
    cfg.data_dir = data.into();
    cfg.ldap.paging_key_file = key_file.map(Into::into);
    cfg.resolve().unwrap();
    start_with(&cfg, &StartOptions::default()).await.unwrap()
}

struct Page {
    dns: Vec<String>,
    code: LdapResultCode,
    cookie: Vec<u8>,
}

/// One anonymous subtree search of `base` on `conn`. `controls` go on the request as they are.
async fn search(
    conn: &mut Framed<TcpStream, LdapCodec>,
    msgid: i32,
    base: &str,
    controls: Vec<LdapControl>,
) -> Page {
    let req = LdapSearchRequest {
        base: base.into(),
        scope: LdapSearchScope::Subtree,
        aliases: LdapDerefAliases::Never,
        sizelimit: 0,
        timelimit: 0,
        typesonly: false,
        filter: LdapFilter::Present("objectClass".into()),
        attrs: vec!["uid".into()],
    };
    conn.send(LdapMsg {
        msgid,
        op: LdapOp::SearchRequest(req),
        ctrl: controls,
    })
    .await
    .unwrap();
    let mut page = Page {
        dns: vec![],
        code: LdapResultCode::Other,
        cookie: vec![],
    };
    loop {
        // A reply that never comes fails the test instead of hanging it.
        let msg = tokio::time::timeout(Duration::from_secs(10), conn.next())
            .await
            .expect("no reply within 10 s")
            .unwrap()
            .unwrap();
        match msg.op {
            LdapOp::SearchResultEntry(e) => page.dns.push(e.dn),
            LdapOp::SearchResultDone(r) => {
                page.code = r.code;
                for c in msg.ctrl {
                    if let LdapControl::SimplePagedResults { cookie, .. } = c {
                        page.cookie = cookie;
                    }
                }
                return page;
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }
}

fn as_of(value: &str) -> LdapControl {
    LdapControl::Unknown {
        oid: AS_OF_CONTROL_OID.into(),
        criticality: false,
        value: Some(value.as_bytes().to_vec()),
    }
}

fn paged(size: i64, cookie: Vec<u8>) -> LdapControl {
    LdapControl::SimplePagedResults { size, cookie }
}

async fn connect(addr: SocketAddr) -> Framed<TcpStream, LdapCodec> {
    Framed::new(
        TcpStream::connect(addr).await.unwrap(),
        LdapCodec::default(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_replay_is_bounded_by_the_search_time_limit() {
    let tmp = tempfile::tempdir().unwrap();
    // Enough history that replaying it back to sequence 1 takes well over 1 ms.
    plant(tmp.path(), &["ted"], 10_000);
    let r = start(tmp.path(), 1).await;
    let mut conn = connect(r.ldap_addr).await;
    // The searched entry exists at sequence 1, so the search reaches the replay.
    let began = Instant::now();
    let p = search(&mut conn, 1, &format!("uid=ted,{SUFFIX}"), vec![as_of("1")]).await;
    assert_eq!(p.code, LdapResultCode::TimeLimitExceeded, "{:?}", p.dns);
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
}

/// The control for the test above: the same replay with a time limit that does not bite
/// returns the entry, so the time limit is what ends the other search.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_history_replay_succeeds_with_a_large_time_limit() {
    let tmp = tempfile::tempdir().unwrap();
    plant(tmp.path(), &["ted"], 10_000);
    let r = start(tmp.path(), 10_000).await;
    let mut conn = connect(r.ldap_addr).await;
    let p = search(&mut conn, 1, &format!("uid=ted,{SUFFIX}"), vec![as_of("1")]).await;
    assert_eq!(p.code, LdapResultCode::Success, "{:?}", p.dns);
    assert_eq!(p.dns, vec![format!("uid=ted,{SUFFIX}")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paged_walk_keeps_its_page_one_snapshot_across_a_write() {
    let tmp = tempfile::tempdir().unwrap();
    let people = ["ann", "ben", "cal", "dee", "eve"];
    plant(tmp.path(), &people, 0);
    let r = start(tmp.path(), 10_000).await;
    let mut conn = connect(r.ldap_addr).await;

    let first = search(&mut conn, 1, SUFFIX, vec![paged(2, vec![])]).await;
    assert_eq!(first.code, LdapResultCode::Success);
    assert_eq!(first.dns.len(), 2, "{:?}", first.dns);
    assert!(!first.cookie.is_empty(), "page 1 must leave a cookie");

    // A write after page 1: the walk must not see it.
    r.directory
        .add(&Principal::Admin(ADMIN.into()), person("fay", "fay"))
        .unwrap();

    let mut dns = first.dns;
    let mut cookie = first.cookie;
    let mut msgid = 2;
    loop {
        let p = search(&mut conn, msgid, SUFFIX, vec![paged(2, cookie.clone())]).await;
        msgid += 1;
        assert_eq!(p.code, LdapResultCode::Success);
        dns.extend(p.dns);
        if p.cookie.is_empty() {
            break;
        }
        cookie = p.cookie;
    }
    let people_dns = dns.iter().filter(|d| d.starts_with("uid=")).count();
    assert_eq!(people_dns, people.len(), "{dns:?}");
    assert!(dns.iter().all(|d| !d.starts_with("uid=fay,")), "{dns:?}");
    // The walk's later pages were read from history, not the live index.
    assert!(r.paging.fallbacks() > 0, "no page was read from history");
}

/// A cookie is accepted by a member with the same paging key file and refused by one with another.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookie_works_on_a_member_with_the_same_key_only() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let write_key = |name: &str, byte: char| {
        let f = tmp.path().join(name);
        std::fs::write(&f, byte.to_string().repeat(48)).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        f
    };
    let (same, other) = (write_key("same.key", 'k'), write_key("other.key", 'j'));
    let people = ["ann", "ben", "cal"];
    // Members a and b share a key file; c has another. Each has the same data.
    let mut members = Vec::new();
    for (name, key) in [("a", &same), ("b", &same), ("c", &other)] {
        let d = tmp.path().join(name);
        std::fs::create_dir(&d).unwrap();
        plant(&d, &people, 0);
        members.push(start_keyed(&d, 10_000, Some(key)).await);
    }
    let mut conn_a = connect(members[0].ldap_addr).await;
    let first = search(&mut conn_a, 1, SUFFIX, vec![paged(2, vec![])]).await;
    assert_eq!(first.code, LdapResultCode::Success);
    assert!(!first.cookie.is_empty());

    let mut conn_b = connect(members[1].ldap_addr).await;
    let second = search(&mut conn_b, 1, SUFFIX, vec![paged(2, first.cookie.clone())]).await;
    assert_eq!(second.code, LdapResultCode::Success, "{:?}", second.dns);
    assert!(
        second.dns.iter().all(|d| !first.dns.contains(d)),
        "{:?}",
        second.dns
    );

    let mut conn_c = connect(members[2].ldap_addr).await;
    let refused = search(&mut conn_c, 1, SUFFIX, vec![paged(2, first.cookie)]).await;
    assert_eq!(
        refused.code,
        LdapResultCode::UnwillingToPerform,
        "{:?}",
        refused.dns
    );
}
