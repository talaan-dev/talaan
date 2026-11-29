//! Load test for a running Talaan server, using a real LDAP client.
//!
//! ```sh
//! TALAAN_ADMIN_PASSWORD=... cargo run --release --example bench -- \
//!     --url ldap://127.0.0.1:3389 --suffix dc=example,dc=org --users 1000 --concurrency 16 --seconds 10
//! ```
//!
//! Phases: add users (one write each), concurrent searches, concurrent binds (Argon2id),
//! and time-travel searches. Prints throughput and latency percentiles per phase.

use ldap3::{LdapConnAsync, Scope, controls::RawControl};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

const AS_OF: &str = "2.25.203361157072571637504597907948600948491";

struct Args {
    url: String,
    suffix: String,
    users: usize,
    with_passwords: usize,
    concurrency: usize,
    seconds: u64,
}

fn args() -> Args {
    let mut a = Args {
        url: "ldap://127.0.0.1:3389".into(),
        suffix: "dc=example,dc=org".into(),
        users: 1000,
        with_passwords: 50,
        concurrency: 16,
        seconds: 10,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    for p in v.chunks(2) {
        let val = p.get(1).cloned().unwrap_or_default();
        match p[0].as_str() {
            "--url" => a.url = val,
            "--suffix" => a.suffix = val,
            "--users" => a.users = val.parse().expect("--users"),
            "--with-passwords" => a.with_passwords = val.parse().expect("--with-passwords"),
            "--concurrency" => a.concurrency = val.parse().expect("--concurrency"),
            "--seconds" => a.seconds = val.parse().expect("--seconds"),
            other => panic!("unknown flag {other}"),
        }
    }
    a
}

/// Throughput and latency percentiles of one phase.
fn report(name: &str, mut lat: Vec<Duration>, wall: Duration) {
    lat.sort();
    let pct =
        |p: f64| lat[((lat.len() as f64 * p) as usize).min(lat.len() - 1)].as_secs_f64() * 1000.0;
    println!(
        "{name:<28} {:>8} ops  {:>9.0} ops/s   p50 {:>7.2} ms   p95 {:>7.2} ms   p99 {:>7.2} ms",
        lat.len(),
        lat.len() as f64 / wall.as_secs_f64(),
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
}

async fn connect(url: &str) -> ldap3::Ldap {
    let (conn, ld) = LdapConnAsync::new(url).await.expect("connect");
    ldap3::drive!(conn);
    ld
}

async fn admin(a: &Args, pw: &str) -> ldap3::Ldap {
    let mut ld = connect(&a.url).await;
    ld.simple_bind(&format!("cn=admin,{}", a.suffix), pw)
        .await
        .unwrap()
        .success()
        .expect("admin bind");
    ld
}

/// Run `op` on `concurrency` connections for `seconds`; collect every latency.
async fn load<F, Fut>(a: &Args, pw: &str, op: F) -> (Vec<Duration>, Duration)
where
    F: Fn(ldap3::Ldap, usize) -> Fut + Send + Sync + 'static + Clone,
    Fut: std::future::Future<Output = (ldap3::Ldap, Duration)> + Send,
{
    let deadline = Instant::now() + Duration::from_secs(a.seconds);
    let start = Instant::now();
    let mut tasks = Vec::new();
    for w in 0..a.concurrency {
        let mut ld = admin(a, pw).await;
        let op = op.clone();
        tasks.push(tokio::spawn(async move {
            let (mut lat, mut i) = (Vec::new(), w);
            while Instant::now() < deadline {
                let (l, d) = op(ld, i).await;
                ld = l;
                lat.push(d);
                i += 7919; // spread keys across workers
            }
            lat
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    (all, start.elapsed())
}

#[tokio::main]
async fn main() {
    let a = Arc::new(args());
    let pw = std::env::var("TALAAN_ADMIN_PASSWORD").expect("set TALAAN_ADMIN_PASSWORD");
    let people = format!("ou=people,{}", a.suffix);
    println!(
        "talaan bench: {} users ({} with passwords), {} connections, {} s per phase\n",
        a.users, a.with_passwords, a.concurrency, a.seconds
    );

    // 1. Adds: one durable write (log append + projection) each.
    let mut ld = admin(&a, &pw).await;
    let (mut lat, t0) = (Vec::new(), Instant::now());
    for i in 0..a.users {
        let uid = format!("bench{i}");
        let cn = format!("Bench User {i}");
        let mut attrs = vec![
            ("objectClass", HashSet::from(["inetOrgPerson"])),
            ("cn", HashSet::from([cn.as_str()])),
            ("sn", HashSet::from(["Bench"])),
        ];
        let pwv = format!("bench-password-{i}");
        if i < a.with_passwords {
            attrs.push(("userPassword", HashSet::from([pwv.as_str()])));
        }
        let s = Instant::now();
        ld.add(&format!("uid={uid},{people}"), attrs)
            .await
            .unwrap()
            .success()
            .expect("add");
        lat.push(s.elapsed());
    }
    report("add (durable write)", lat, t0.elapsed());
    // A log position about halfway through the adds, for the time-travel phase.
    let mid_seq = a.users / 2;

    // 2. Searches by uid (equality, subtree).
    let p = people.clone();
    let n = a.users;
    let (lat, wall) = load(&a, &pw, move |mut ld, i| {
        let p = p.clone();
        async move {
            let s = Instant::now();
            let (rs, _) = ld
                .search(
                    &p,
                    Scope::Subtree,
                    &format!("(uid=bench{})", i % n),
                    vec!["cn", "mail"],
                )
                .await
                .unwrap()
                .success()
                .unwrap();
            assert_eq!(rs.len(), 1);
            (ld, s.elapsed())
        }
    })
    .await;
    report("search uid= (subtree)", lat, wall);

    // 3. Binds as users: dominated by Argon2id verification, by design.
    let p = people.clone();
    let url = a.url.clone();
    let k = a.with_passwords.max(1);
    let (lat, wall) = load(&a, &pw, move |_ld, i| {
        let p = p.clone();
        let url = url.clone();
        async move {
            let mut ld = connect(&url).await;
            let j = i % k;
            let s = Instant::now();
            ld.simple_bind(&format!("uid=bench{j},{p}"), &format!("bench-password-{j}"))
                .await
                .unwrap()
                .success()
                .unwrap();
            let d = s.elapsed();
            (ld, d)
        }
    })
    .await;
    report("bind (Argon2id verify)", lat, wall);

    // 4. Time-travel searches: rebuild the directory as of a past log position.
    let p = people.clone();
    let (lat, wall) = load(&a, &pw, move |mut ld, i| {
        let p = p.clone();
        async move {
            let s = Instant::now();
            let ctrl = RawControl {
                ctype: AS_OF.into(),
                crit: true,
                val: Some(mid_seq.to_string().into_bytes()),
            };
            let _ = ld
                .with_controls(ctrl)
                .search(
                    &p,
                    Scope::Subtree,
                    &format!("(uid=bench{})", i % mid_seq.max(1)),
                    vec!["cn"],
                )
                .await
                .unwrap()
                .success()
                .unwrap();
            (ld, s.elapsed())
        }
    })
    .await;
    report("search as-of (time travel)", lat, wall);
}
