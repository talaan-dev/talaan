# Talaan

Talaan's server binary. The modules are separate repos under github.com/talaan-dev, taken from
crates.io (see Cargo.toml). Clone the ones you work on side by side, e.g. in one parent
directory. Plan: docs/PLAN.md.

## Commands

- Build: `cargo build -j2` (a full build is several GB; lower -j on a small machine)
- Test: `cargo test -j2` (unit tests); end-to-end and load tests live in the
  talaan-e2e repo (patch it to this checkout, see its README)
- Lint: `cargo fmt --check && cargo clippy -j2 --all-targets -- -D warnings`
- Every module alone (CI does this): `cargo clippy -j2 --no-default-features --features <f> -- -D warnings`
- Run: `TALAAN_ADMIN_PASSWORD=... cargo run`
- Workflows: `actionlint`
- Changing a module: edit its repo, tag a new version there, then bump the `tag` here for
  every talaan-* dependency that depends on it (all must agree on talaan-core's tag, or
  Cargo builds two copies and the types will not match). For local work use a `[patch]`
  in `.cargo/config.toml` (see README), never a committed path dependency.

## Rules

- `talaan-core` has no I/O and no protocol crates. Adapters depend on core, never on each
  other: shared needs go into core as a port (`Observer`, `EventSink`, `EntryStore`).
- Every change goes through `talaan_core::Directory` and emits a `DirectoryEvent`.
  Never write to the store from an adapter (restore uses `RedbStore::import`, nothing else).
- Never return or log `userPassword`; redact events before they leave the server.
  The only exception is the admin-only backup export.
- New optional functionality is a crate plus a Cargo feature plus a `[modules]` switch.
  Code behind a feature must build alone (`--no-default-features --features <f>`).
- No stubs for planned features (cluster, web, mcp); the CLI says "planned" instead.
- Run the full test + clippy before every commit.

## Mistakes to avoid (add one each time Claude gets something wrong here)

- Write each test assertion from the spec, not from a guess at current behaviour
  (an early e2e test asserted 409 for deleting a leaf user; correct is 204).
- `cargo fmt` rewrites files: re-read before editing with exact-match tools.
- Never put a cargo target dir in /tmp: on this machine it is a 5.9 GB RAM-backed tmpfs and
  filling it stops every command.
- Measure before fixing performance: the first guess (Argon2 concurrency) for the memory
  growth was wrong; per-phase RSS showed the allocator was the cause.
- Scripted edits: never let a whitespace-insensitive pattern's *leading* whitespace consume
  the previous newline (it joined YAML/TOML lines twice). After any scripted edit, render or
  parse the result with the real tool (helm template + talaan config, actionlint).
- Keep one test-server per port: a leftover server from an earlier run answered a later
  benchmark with the wrong password. Check `ss -ltnp` before blaming the code.
- Before every tag, run the per-feature clippy loop from ci.yml (`--no-default-features --features <each>`), not
  only the full build: 0.3.1 shipped a `let` that lost its `#[cfg(feature = "raft")]` when a line was inserted
  between the attribute and the statement, and only the minimal build caught it. Insert new lines ABOVE an
  existing `#[cfg]`, never between it and its item.
- Since 0.4.1 the binary takes its talaan-* dependencies from crates.io (version only), so a
  patch release of one crate reaches the binary without re-tagging every crate (Cargo refuses a
  [patch] that points to the same git URL). For cross-repo dev, add [patch.crates-io] entries
  pointing at your local clones in a `.cargo/config.toml` in their parent directory, outside every
  repo, and never commit a Cargo.lock written while it's active (it records the patches).
