//! `talaan compact` on a cluster member is refused by the binary while cluster compaction is off
//! (`ops::CLUSTER_COMPACTION`): one clear message, a failing exit, and no network call (the config names no
//! member to call).

use std::process::Command;

#[test]
fn compact_on_a_cluster_member_is_refused_before_any_network_call() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("talaan.toml");
    std::fs::write(
        &config,
        format!(
            "data_dir = \"{}\"\n\n[cluster]\nid = 1\n",
            dir.path().join("data").display()
        ),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_talaan"))
        .arg("--config")
        .arg(&config)
        .args(["compact", "--before", "1", "--yes"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "compact on a member must fail");
    assert!(
        stderr.contains("cluster compaction is not available in this release"),
        "{stderr}"
    );
    assert!(
        !dir.path().join("data").exists(),
        "a refused compaction opens nothing"
    );
}
