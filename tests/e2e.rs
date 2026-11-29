//! Start a real server and drive it with a real LDAP client and SCIM over HTTP.

use ldap3::{LdapConnAsync, Mod, Scope, SearchEntry, controls::RawControl, exop::WhoAmI};
use serde_json::{Value, json};
use std::collections::HashSet;
use talaan::{config::Config, server};
use talaan_core::{AS_OF_CONTROL_OID, Principal};

const PW: &str = "correct-horse-battery";
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

async fn boot(dir: &std::path::Path) -> server::Running {
    let mut cfg = Config {
        suffix: "dc=talaan,dc=test".into(),
        data_dir: dir.into(),
        ..Config::default()
    };
    cfg.ldap.listen = "127.0.0.1:0".into();
    cfg.http.listen = "127.0.0.1:0".into();
    cfg.admin_password = Some(PW.into());
    cfg.api_token = Some(TOKEN.into());
    cfg.resolve().unwrap();
    server::start(&cfg).await.unwrap()
}

fn set<'a>(v: &[&'a str]) -> HashSet<&'a str> {
    v.iter().copied().collect()
}

#[tokio::test]
async fn ldap_end_to_end_with_time_travel() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = boot(tmp.path()).await;
    let (conn, mut ld) = LdapConnAsync::new(&format!("ldap://{}", srv.ldap_addr))
        .await
        .unwrap();
    ldap3::drive!(conn);

    // Anonymous: root DSE yes, tree no.
    let (dse, _) = ld
        .search("", Scope::Base, "(objectClass=*)", vec!["+", "*"])
        .await
        .unwrap()
        .success()
        .unwrap();
    let dse = SearchEntry::construct(dse[0].clone());
    assert_eq!(
        dse.attrs["supportedControl"],
        vec![AS_OF_CONTROL_OID.to_string()]
    );
    assert_eq!(
        ld.search(
            "dc=talaan,dc=test",
            Scope::Subtree,
            "(objectClass=*)",
            vec!["*"]
        )
        .await
        .unwrap()
        .1
        .rc,
        50
    );

    // Wrong then right admin password.
    assert_eq!(
        ld.simple_bind("cn=admin,dc=talaan,dc=test", "nope")
            .await
            .unwrap()
            .rc,
        49
    );
    ld.simple_bind("CN=Admin, DC=talaan,DC=test", PW)
        .await
        .unwrap()
        .success()
        .unwrap();

    ld.add(
        "uid=juan,ou=people,dc=talaan,dc=test",
        vec![
            ("objectClass", set(&["inetOrgPerson"])),
            ("cn", set(&["Juan Dela Cruz"])),
            ("sn", set(&["Dela Cruz"])),
            ("mail", set(&["juan@example.ph"])),
            ("userPassword", set(&["juan-password"])),
        ],
    )
    .await
    .unwrap()
    .success()
    .unwrap();
    let head_before_change = srv.directory.store().head().unwrap();

    // Duplicate add fails; add under a missing parent fails.
    let dup = ld
        .add(
            "uid=juan,ou=people,dc=talaan,dc=test",
            vec![("objectClass", set(&["top"]))],
        )
        .await
        .unwrap();
    assert_eq!(dup.rc, 68);
    let orphan = ld
        .add(
            "uid=x,ou=nowhere,dc=talaan,dc=test",
            vec![("objectClass", set(&["top"]))],
        )
        .await
        .unwrap();
    assert_eq!(orphan.rc, 32);

    ld.modify(
        "uid=juan,ou=people,dc=talaan,dc=test",
        vec![Mod::Replace("mail", set(&["juan@new.ph"]))],
    )
    .await
    .unwrap()
    .success()
    .unwrap();

    // Search: filter, password never returned, operational attrs only on request.
    let (rs, _) = ld
        .search(
            "dc=talaan,dc=test",
            Scope::Subtree,
            "(&(objectClass=inetOrgPerson)(cn=juan*))",
            vec!["*"],
        )
        .await
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(rs.len(), 1);
    let e = SearchEntry::construct(rs[0].clone());
    assert_eq!(e.attrs["mail"], vec!["juan@new.ph"]);
    assert!(
        !e.attrs
            .keys()
            .any(|k| k.eq_ignore_ascii_case("userPassword"))
    );
    assert!(!e.attrs.contains_key("entryUUID"));

    // Time travel: the same search as of before the modify sees the old mail.
    let (old, _) = ld
        .with_controls(RawControl {
            ctype: AS_OF_CONTROL_OID.into(),
            crit: true,
            val: Some(head_before_change.to_string().into_bytes()),
        })
        .search(
            "dc=talaan,dc=test",
            Scope::Subtree,
            "(uid=juan)",
            vec!["mail"],
        )
        .await
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(
        SearchEntry::construct(old[0].clone()).attrs["mail"],
        vec!["juan@example.ph"]
    );

    // Unknown critical control is refused (RFC 4511 §4.1.11).
    let r = ld
        .with_controls(RawControl {
            ctype: "1.2.3.4.5".into(),
            crit: true,
            val: None,
        })
        .search(
            "dc=talaan,dc=test",
            Scope::Base,
            "(objectClass=*)",
            vec!["1.1"],
        )
        .await
        .unwrap();
    assert_eq!(r.1.rc, 12);

    assert!(
        ld.compare("uid=juan,ou=people,dc=talaan,dc=test", "sn", "dela cruz")
            .await
            .unwrap()
            .equal()
            .unwrap()
    );

    // The user can bind with the (now hashed) password and is who they say.
    let (c2, mut user) = LdapConnAsync::new(&format!("ldap://{}", srv.ldap_addr))
        .await
        .unwrap();
    ldap3::drive!(c2);
    user.simple_bind("uid=juan,ou=people,dc=talaan,dc=test", "juan-password")
        .await
        .unwrap()
        .success()
        .unwrap();
    let (exop, _) = user.extended(WhoAmI).await.unwrap().success().unwrap();
    assert_eq!(
        exop.val.unwrap(),
        b"dn:uid=juan,ou=people,dc=talaan,dc=test"
    );
    // Users may not change other attributes, or delete.
    let denied = user
        .modify(
            "uid=juan,ou=people,dc=talaan,dc=test",
            vec![Mod::Replace("mail", set(&["x@y"]))],
        )
        .await
        .unwrap();
    assert_eq!(denied.rc, 50);
    assert_eq!(
        user.delete("uid=juan,ou=people,dc=talaan,dc=test")
            .await
            .unwrap()
            .rc,
        50
    );

    // Non-leaf delete refused; leaf delete works.
    assert_eq!(
        ld.delete("ou=people,dc=talaan,dc=test").await.unwrap().rc,
        66
    );
    ld.delete("uid=juan,ou=people,dc=talaan,dc=test")
        .await
        .unwrap()
        .success()
        .unwrap();

    // History has all three changes, with the actor, and no password.
    let hist = srv.directory.history(
        &Principal::Admin("cn=admin,dc=talaan,dc=test".into()),
        "uid=juan,ou=people,dc=talaan,dc=test",
    );
    let hist = hist.unwrap();
    assert_eq!(hist.len(), 3);
    assert_eq!(hist[1].actor, "cn=admin,dc=talaan,dc=test");
    assert!(
        hist[0]
            .entry
            .as_ref()
            .unwrap()
            .get("userPassword")
            .is_none()
    );
    ld.unbind().await.unwrap();
}

#[tokio::test]
async fn scim_and_http_api() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = boot(tmp.path()).await;
    let base = format!("http://{}", srv.http_addr.unwrap());
    let c = reqwest::Client::new();
    let auth = format!("Bearer {TOKEN}");

    assert_eq!(
        c.get(format!("{base}/livez"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("{base}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        c.get(format!("{base}/scim/v2/Users"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let user: Value = c
        .post(format!("{base}/scim/v2/Users"))
        .header("authorization", &auth)
        .header("content-type", "application/scim+json")
        .body(json!({"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"maria",
                     "name":{"givenName":"Maria","familyName":"Clara"},"emails":[{"value":"maria@example.ph"}],
                     "password":"maria-password"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = user["id"].as_str().unwrap().to_string();
    assert_eq!(user["displayName"], "Maria Clara");

    let dup = c
        .post(format!("{base}/scim/v2/Users"))
        .header("authorization", &auth)
        .body(r#"{"userName":"maria"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), 409);

    let list: Value = c
        .get(format!("{base}/scim/v2/Users"))
        .query(&[("filter", r#"userName eq "maria""#)])
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["totalResults"], 1);

    let group: Value = c
        .post(format!("{base}/scim/v2/Groups"))
        .header("authorization", &auth)
        .body(json!({"displayName":"admins","members":[{"value": id}]}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(group["members"][0]["value"], id.as_str());

    // A SCIM-created user can log in over LDAP: one store, two protocols.
    let (conn, mut ld) = LdapConnAsync::new(&format!("ldap://{}", srv.ldap_addr))
        .await
        .unwrap();
    ldap3::drive!(conn);
    ld.simple_bind("uid=maria,ou=people,dc=talaan,dc=test", "maria-password")
        .await
        .unwrap()
        .success()
        .unwrap();
    let (rs, _) = ld
        .search(
            "ou=groups,dc=talaan,dc=test",
            Scope::OneLevel,
            "(member=uid=maria,ou=people,dc=talaan,dc=test)",
            vec!["cn"],
        )
        .await
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(rs.len(), 1);

    let put = c
        .put(format!("{base}/scim/v2/Users/{id}"))
        .header("authorization", &auth)
        .body(json!({"userName":"maria","displayName":"Maria C.","emails":[]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);

    // History and the change feed.
    let hist: Value = c
        .get(format!("{base}/api/v1/history"))
        .query(&[("dn", "uid=maria,ou=people,dc=talaan,dc=test")])
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hist.as_array().unwrap().len(), 2);
    assert_eq!(hist[0]["actor"], "cn=api");
    assert!(!hist.to_string().to_lowercase().contains("userpassword"));

    // Time travel over HTTP: as of the first change to maria, the old display name.
    let first_seq = hist[0]["seq"].as_u64().unwrap();
    let then: Value = c
        .get(format!("{base}/api/v1/search"))
        .query(&[("filter", "(uid=maria)"), ("asOf", &first_seq.to_string())])
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(then[0]["attributes"]["cn"][0], "Maria Clara");

    let feed: Value = c
        .get(format!("{base}/api/v1/events?after=0"))
        .header("authorization", &auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(feed.as_array().unwrap().len() >= 5);

    assert_eq!(
        c.delete(format!("{base}/scim/v2/Users/{id}"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        c.get(format!("{base}/scim/v2/Users/{id}"))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    let m = c
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        m.contains("talaan_ldap_operations_total{op=\"bind\",result=\"Success\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("talaan_directory_events_total{op=\"deleted\"} 1"),
        "{m}"
    );
}

#[tokio::test]
async fn backup_over_http_and_point_in_time_restore() {
    let tmp = tempfile::tempdir().unwrap();
    let srv = boot(tmp.path()).await;
    let url = format!("http://{}", srv.http_addr.unwrap());
    let admin = Principal::Admin("cn=admin,dc=talaan,dc=test".into());
    let d = srv.directory.clone();
    let user = talaan_core::Entry::new("uid=ana,ou=people,dc=talaan,dc=test")
        .with("objectClass", &["inetOrgPerson"])
        .with("sn", &["Reyes"])
        .with("userPassword", &["ana-password"]);
    let added = d.add(&admin, user).unwrap();
    d.modify(
        &admin,
        "uid=ana,ou=people,dc=talaan,dc=test",
        &[talaan_core::Modification::Replace(
            "sn".into(),
            vec!["Cruz".into()],
        )],
    )
    .unwrap();

    // Short login name "admin" works for Basic auth; wrong password is refused.
    let out = tmp.path().join("backup.jsonl");
    let bad = talaan::ops::backup_online(
        &url,
        talaan::ops::Auth::Login("admin".into(), "nope".into()),
        &tmp.path().join("x"),
    )
    .await;
    assert!(bad.unwrap_err().contains("401"));
    let n = talaan::ops::backup_online(
        &url,
        talaan::ops::Auth::Login("admin".into(), PW.into()),
        &out,
    )
    .await
    .unwrap();
    assert_eq!(n, srv.directory.store().head().unwrap());

    // Restore up to the add (before the modify) into a fresh data dir.
    let restored = tmp.path().join("restored");
    let cfg = Config {
        data_dir: restored.clone(),
        ..Config::default()
    };
    let (count, head) = talaan::ops::restore(&cfg, &out, Some(&added.seq.to_string())).unwrap();
    assert_eq!((count, head), (added.seq, added.seq));
    let store = talaan_store_redb::RedbStore::open(&restored.join("talaan.redb")).unwrap();
    use talaan_core::EntryStore;
    let ana = store
        .get("uid=ana,ou=people,dc=talaan,dc=test")
        .unwrap()
        .unwrap();
    assert_eq!(ana.first("sn"), Some("Reyes"));
    // Password hashes survive a backup, so restored users can still log in.
    assert!(ana.first("userPassword").unwrap().starts_with("{ARGON2}"));
    drop(store);
    // Restoring over a non-empty data dir is refused.
    assert!(
        talaan::ops::restore(&cfg, &out, None)
            .unwrap_err()
            .contains("not empty")
    );
}
