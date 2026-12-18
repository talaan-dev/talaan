# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-19

### Added
- `[ldap] paging_key_file`: a random key (at least 32 bytes) that signs LDAP paged-results cookies. Required in cluster mode, the same file on every member. On a single server, unset means a random key per process, so paged searches end at restart. On Unix the file must not be readable by other users or writable by its group (0400, 0600, or 0440 as a Kubernetes `fsGroup` mount gives), and is at most 4 KiB; startup reads it once and refuses a key under 32 bytes. The key is not derived from the cluster secret: cookies are readable by every LDAP reader, so a key derived from a shared secret would be checkable offline. The key is never printed.
- `/metrics` exports `talaan_ldap_paged_history_pages_total`: paged LDAP search pages read from history instead of the live index (a page after a write, or from a member that lags).
- Certificate mode for Raft (`cluster.auth = "both"` or `"certs"`, talaan-raft 0.7.0): the Raft listener
  accepts TLS only and requires a member certificate chained to a pinned intermediate
  (`cluster.member_intermediates`, `cluster.cluster_id`). Raft is refused on plain HTTP in this mode, and
  `/raft/status` reports `mode`, `accepted_member_spki` and `cert_issuer_spki`.
- Every member polls the others' release every 10 s, for the version gate (minimum release 0.8.0).
- In `certs` and `both` the binary serves talaan-raft's certificate-aware routers (`router_with_auth`, with the
  member certificate as the admission) and presents the member certificate on outbound Raft traffic and
  forwarded writes.
- A `cluster.raft_ca_file` that is the committed test root (`testdata/raft-e2e/ca.pem`) is refused at start.
- `talaan cluster add --spki <pin>` sets the joiner's certificate pin on its member record (`sha256/<base64>`).
- `talaan cluster rebind <id> --spki <pin>` sets the pin a member's record is bound to (talaan-raft
  `rebind_member`), to renew a member's key. Both work only with `cluster.auth = "secret"`: in `both` and `certs` the
  certificate listener refuses membership changes (403).
- The release poll logs a warning when a certificate admission is made without a bound key (a record with no
  pin). The count is `Access::unbound_admissions()`; it is in the log only, not in `/metrics`.
- `/metrics` exports the Raft timings: `talaan_raft_apply_seconds{kind}`, `talaan_raft_lock_wait_seconds{op}`, `talaan_raft_lock_hold_seconds{section}`, `talaan_raft_snapshot_build_seconds` and `talaan_raft_snapshot_body_bytes` (talaan-metrics 0.4.6, fed by talaan-raft's observer in a cluster).

### Changed
- LDAP (talaan-ldap 0.7.0): a critical request control that the operation does not act on is refused with unavailableCriticalExtension (12); ManageDsaIT and the password policy control are accepted on every operation, and non-critical controls are still ignored. A search limit that is empty or outside 32-bit range closes the connection after a Notice of Disconnection. Refused requests are counted under `op="refused"` in the LDAP operation metrics.
- LDAP paged results pin the search to one directory snapshot (talaan-ldap). Cookies from earlier versions are refused with unwillingToPerform (53), so a client that was paging when the server was upgraded starts the search again. Across a rolling upgrade, a paged search that moves between old and new members also restarts.
- Cluster deployments need `paging_key_file` (startup fails without it). The Helm chart mounts it from chart version 0.10.0 (talaan-dev/helm-charts#35); a cluster deployed with an older chart must add the file before upgrading.
- `[web] session_secret_file` gets the same checks as `ldap.paging_key_file`: not readable by other users and not writable by its group (0400, 0600 or 0440), at most 4 KiB, at least 32 bytes once trimmed. A session key file readable by other users or writable by its group now stops the start.
- The search time limit (`[limits] search_time_limit_ms`) also bounds the history replay of an as-of search (talaan-core 0.4.24, talaan-store-redb 0.4.5): past it, the search ends with timeLimitExceeded.
- `[web] session_secret_file` and `[ldap] paging_key_file` must hold different keys; startup refuses identical keys. Both files are read through one open handle, so the mode and size checks apply to the bytes that are read.
- Depends on talaan-raft 0.7.3 (crates.io, no git revision). Snapshot writes no longer stall applies: applies wait only for the short final step that records a snapshot. Snapshot bodies are stored in a new `snapshots.redb` next to `raft.redb` in the data directory; a file-level copy (backup or restore) must include both files together. The first start after the upgrade builds a snapshot at open, and while a new snapshot is staged the disk holds about two snapshot bodies at once. After a compaction cut or a Revoke, routine snapshots continue while a member is down. To roll back a member to 0.7.x, stop it, remove the settings 0.7.x does not know (`[ldap] paging_key_file`, `cluster.auth`, `cluster.cluster_id`, `cluster.member_intermediates`; a cluster in certificate mode switches back to `"secret"` first), and start the earlier release on the same data directory (tested once, three members in `"secret"` mode).
- Founding members start unbound: a `[cluster.members]` or `--seed-from` record has no certificate pin, so its
  admissions are by id alone (any certificate from the member intermediates that names the id) and count as
  unbound until it is rebound.
- The package version is 0.8.0 (the version gate needs it to pass for this build).
- The CLI's cluster commands send no cluster secret in `certs` mode and refuse a leader redirect from https to plain HTTP.
- `/readyz` on a clustered member returns 503 until it knows a leader and has applied up to the commit index it last
  learned from the leader (within 16 entries); the leader is ready once it has applied an entry of its own term.
  A non-clustered server answers as before.

### Upgrade
- Order for certificate mode: upgrade every member with `cluster.auth = "secret"`; once all run 0.8.0, set each
  member's pin with `talaan cluster rebind <id> --spki <pin>`; then switch to `"both"` or `"certs"`. The switch is
  not rolling: members in `"secret"` and in certificate mode do not replicate with each other, so stop every member,
  change `cluster.auth` on all of them, then start them again. Writes are unavailable while they are stopped. Membership
  changes, rebind included, are refused on the certificate listener, so a cluster already in `both` or `certs`
  goes back to `"secret"` to rebind. The unpinned-admission warning stops growing once every member is pinned.
- A downgrade drops the pins (an earlier release does not keep the field when it rewrites a record): rebind after
  upgrading again.
- talaan-store-redb 0.4.4 (LAYOUT 4) rebuilds the index on the first start. For 50k entries that is about 34 s and
  204 MB peak RSS. A rollback to an earlier layout rebuilds again, peaking at about 305 MB, so the first start
  after a rollback needs a 384Mi memory limit.
- A `[cluster.members]` key must be the plain decimal member id. A key with a sign or leading zeros (`08`, `+8`),
  or two keys for the same id (`8` and `+8`), is now refused at start; earlier releases accepted them. Before
  upgrading, change each such key to its plain id (`8`) in the config of every member: a member that still has one
  does not start.

### Limits
- A cluster member that comes back with an empty data directory under its old id stays a Learner: the leader resends from where the member used to be and does not send it a snapshot. Restart the leader (it then sends a snapshot), or remove the old id and add the member under a new id. A fix is planned.
- Cluster compaction is not in 0.8.0. `talaan compact` on a cluster member and `POST /raft/compact` are refused with a
  message, and no member runs a compactor. Each removed event is a write, and on slow storage that write can take
  about 100 ms, which stalls a cluster; cluster compaction returns after a store change. Standalone offline
  compaction (`talaan compact` on a stopped standalone server) is in this release.
- Mutual member authentication is not complete (tracked release gates),
  including that the outbound client does not yet check that the peer's URI SAN matches the member it dials.
  Joins in this mode are refused at start.
- In `certs` mode the cluster secret is not sent on Raft traffic and the Raft routes do not check it; the
  member certificate is the admission. The secret is still required in configuration.
- Membership changes (add, remove, set addresses) are refused in certificate mode: operator certificates
  that would authorise them are not in this build. Use `cluster.auth = "secret"` for membership changes.
- `cluster.auth = "both"` sends the cluster secret and the member certificate on outbound Raft traffic. Inbound
  admission currently needs a member certificate at the TLS handshake, so the secret-only path is not reachable
  through the binary until the listener allows it.
- The `https://` rule applies once membership changes are enabled (a joining or re-addressed member's `raft_url`).

### Fixed
- LDAP (talaan-ldap 0.7.0): a negative search sizeLimit or timeLimit is a protocolError (2); it was read as a positive limit or as no limit. A bind that fails leaves the connection anonymous.
- LDAP (talaan-ldap 0.6.1): a negative paged-results pageSize is a protocolError (2); it was read as an unsigned value and could serve a page. A search with more than one paged-results control is a protocolError. A request frame that cannot be decoded exactly gets a Notice of Disconnection (protocolError) and the connection is closed.

## [0.7.2] - 2026-12-11

### Security

- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650). A crafted JSON request body could exhaust the
  stack while it was parsed (the depth limit did not apply to it) and stop the process. This affects builds with
  the default features, which enable serde_json's `raw_value` (every release binary and image except
  talaan-minimal). RUSTSEC-2026-0649 is patched too; no use of it in Talaan was found. No other change from 0.7.1.

## [0.7.1] - 2026-12-05

### Security

- The forward-auth gateway (talaan-gateway 0.7.1) refuses (403) a user or DN that a header can't carry (a
  control character or DEL) instead of answering 200 without that header. Every identity header is always sent,
  so a proxy replaces a copy the client sent; a group name or group DN a header can't carry is left out on its
  own (the default semicolon form used to drop the whole `X-Talaan-Group-Dns` header), and the JSON form
  escapes DEL.

### Fixed

- Cluster start-up check: a Raft certificate without `serverAuth` now stops the start even when it is also
  expired or not valid yet (the time error used to hide it, so it was only logged).

### Tests

- The Raft certificate check is tested on a chain through an intermediate CA.

## [0.7.0] - 2026-12-05

**Before upgrading:**
- On a cluster, check each member's Raft certificate (below). A CA certificate, or one without `serverAuth` when
  `cluster.raft_ca_file` is set, now stops the server from starting.
- Webhook receivers: move to `x-talaan-signature-256`. `x-talaan-signature` is deprecated; it is still sent,
  unchanged, in this release.
- Anyone who audits through an entry's history without being the admin: changes only to attributes the rules hide
  from them no longer appear there (below).

### Added
- **Password Policy bind control** (talaan-ldap 0.5.0). An LDAP client that sends the draft password-policy
  request control with its bind (SSSD, OpenLDAP's libldap) is told `changeAfterReset` when the user must change
  their password at next login. SSSD 2.8.2 then makes the user change it (tested end to end in talaan-e2e). Only
  changeAfterReset is sent: no expiry, lockout or quality warnings. A wrong password gets no control, whatever the
  account's state, and neither does a bind whose must-change lookup fails. Users who must change their password
  were already refused everything else since 0.6.0; such a client now asks them for the new password instead.
- **Webhook deliveries are signed with a timestamp** (talaan-webhook 0.5.0): every delivery carries
  `x-talaan-timestamp`, and with a secret, `x-talaan-signature-256: t=<unix seconds>,v1=<hex>`, an HMAC-SHA256 over
  `<t>.` and the raw body. A receiver can refuse old deliveries and dedupe on the CloudEvents `id`.
- **`[gateway] group_dns_header` picks the form of `X-Talaan-Group-Dns`** (0.7.0):
  `"semicolon"` (the default, one header with the DNs joined by `;`), `"json"` (one header holding a JSON array)
  or `"repeated"` (one header per group). An unknown value refuses the config at start-up.

### Deprecated
- The `x-talaan-signature` webhook header (HMAC-SHA256 over the body only). Use `x-talaan-signature-256`. It's
  planned for removal in a later release.

### Fixed
- **The must-change-password refusal fails closed** (talaan-core 0.4.21). If a user's own entry couldn't be read
  from the store, operations that should have been refused until they changed their password went ahead. They're
  now refused with the store's error (an internal error, or unwillingToPerform for compacted history). It needs a
  failing store read for that entry; no way to cause one from outside is known.
- `talaan compact --before` with a sequence number beyond the last event no longer sets the boundary above events written later. The cutoff is capped at the head + 1, and the command says when it did.

### Changed
- **History hides changes only to attributes you can't read** (talaan-core 0.4.20). For anyone but the admin, an
  entry's history leaves out a change that touched only attributes the access rules hide from them, so the history
  list no longer shows when and by whom a hidden attribute changed. Additions, renames and deletions are always
  listed. Other places can still show when such a change happened: an entry's modifyTimestamp (if readable), each
  past state's modifyTimestamp in a search with `as_of`, the timeline, and gaps in the global `seq` numbers. See the
  talaan-core 0.4.20 notes.
- **Bare policy group names are cached** (talaan-gateway 0.7.0): `?group=<name>` is resolved once per cache TTL,
  not on every request (at most 1,024 names; any group change clears them). A name that matches several groups is
  logged as a warning instead of an error, and still matches nobody.
- **A Raft append may wait up to 400 ms for a follower** (talaan-raft 0.6.0; it waited 100 ms), so a follower
  that's briefly busy under load isn't counted as failed. Heartbeats stay at 100 ms, so a dead member is noticed
  as fast as before.
- Cluster compaction is planned for 0.8.0, not 0.7.0 (`talaan compact` on a cluster says so).
- talaan-core 0.4.21, talaan-ldap 0.5.0, talaan-webhook 0.5.0 and talaan-raft 0.6.0; talaan-gateway 0.7.0 (#58).
- **The Raft certificate is checked at start** (0.7.0), also on a member that joins later:
  - **Refused, and the whole server doesn't start** (LDAP and HTTP too): a CA certificate (basicConstraints
    CA:TRUE; 0.6.3 only warned), or, when `cluster.raft_ca_file` is set, a certificate without `serverAuth` in its
    extendedKeyUsage. Both are wrong whatever the time; the other members refuse them in the handshake.
  - **Logged as an error, and the server starts** (so LDAP and HTTP keep serving): a certificate that doesn't
    verify against this member's `cluster.raft_ca_file` because it's issued by another CA (or an intermediate is
    missing after it in the file), has expired, or isn't valid yet. These can pass (a clock behind a fresh
    certificate, a CA bundle in the middle of a rotation), and peers with a different bundle may accept it.
  - The check uses this member's own `raft_ca_file`, not its peers'. With no `raft_ca_file`, peers use the
    platform's roots, which aren't checked here.
  - Before upgrading, check each member: `openssl verify -CAfile <raft_ca_file> -untrusted <raft cert> -purpose sslserver <raft cert>`.
    When rotating the Raft CA, put the new CA in every member's `raft_ca_file` before issuing certificates from it.

## [0.6.4] - 2026-12-05

### Fixed
- **A cluster member that stopped while installing a snapshot could restart half-installed**, with some of the
  snapshot's events in and the old log position recorded. The install now imports the snapshot in one transaction
  and records it with a marker, so at restart a member finishes an install whose events are all in, forgets one
  with none of them in (the leader sends it again), and otherwise refuses to start and says what to do
  (talaan-raft 0.5.2, talaan-store-redb 0.4.3). A snapshot whose events don't continue the member's log exactly to
  its head is refused before anything is written. Tested by injecting a stop inside the process after the import,
  a store that refuses the batch, and each restart state built by hand; a real process kill during an install hasn't
  been tested yet. A member keeps this protection only while it runs 0.6.4 or later: don't downgrade a member that
  stopped in the middle of an install before it has started once on 0.6.4.
- `cluster.snapshot_every = 0` is refused at start instead of snapshotting the whole log at every commit
  (talaan-raft 0.5.2). **Before upgrading**, set it to at least 1 or remove it, or the member won't start.

### Changed
- talaan-raft 0.5.2, talaan-store-redb 0.4.3.

## [0.6.3] - 2026-12-04

### Fixed
- **`talaan compact` kept too little history.** For an entry that changed again after the cutoff, time travel between
  the cutoff and that change could omit the entry, or show an older version of it, without an error. Compaction now
  keeps each entry's state at the cutoff, so every answer from the cutoff on is the same as before compacting
  (talaan-store-redb 0.4.2). History already lost by an earlier `talaan compact` can only be recovered from a backup
  made before it; present-day data was never affected.
- **A replica of a compacted primary answered time travel that the primary refuses**, and its answers there could
  omit or misstate entries. The primary now sends where compaction cut its history (`x-talaan-compacted-before` on
  `/api/v1/backup` and `/api/v1/events`, talaan-api 0.4.2; if it can't read it, the page is answered with 503 and
  the replica retries), and the replica records it and refuses below it, as the primary does (talaan-replica 0.4.1). A replica restarted behind a compacted primary no longer stops with
  "diverged".
- **The API gateway's decision cache honours a lock kept only in memory**: on a member that can't reach the writer,
  or for the configured admin, a cached decision kept passing until its TTL ran out after the account or address
  was locked. It now answers 429 while the lock lasts (talaan-gateway 0.6.1, talaan-core 0.4.17).

### Changed
- **A warning when the Raft certificate is a CA certificate** (basicConstraints CA:TRUE): the other members refuse
  it, so Raft can't connect, and every member holds the CA's private key. Use a member certificate. Talaan 0.7.0
  refuses to start with one.
- `talaan compact` on a cluster member says cluster compaction is planned for 0.7.0, and the warning about a rule
  that lets non-admins unlock accounts no longer promises a delegated unlock right for 0.7.0 (it's planned, with no
  release yet).
- talaan-core 0.4.19, talaan-store-redb 0.4.2, talaan-api 0.4.2, talaan-replica 0.4.1, talaan-gateway 0.6.1,
  talaan-mcp 0.4.1. talaan-mcp 0.4.1's security note (GHSA-g898-9h32-wpw2) was already fixed in the server: up to
  0.6.2 the binary built talaan-mcp against the server's own talaan-core (0.4.16), which has the fix.

## [0.6.2] - 2026-12-04

### Changed
- **A failed login no longer answers faster when the stored hash is cheap, missing or can't be checked.** It runs at
  least one Argon2id check at the configured cost: for an account with a legacy hash (`{SSHA}`, `{CRYPT}`, PBKDF2,
  bcrypt), with a hash too costly to check, with no password, or with no account at all, as for one with an ordinary
  hash. A legacy hash still verifies, and is still replaced at the next successful login (talaan-core 0.4.16).
- **A lock replicated from another member answers like a wrong password** (LDAP 49 `invalidCredentials`, HTTP 401),
  also after a restart: the login is still refused, the right password too, until the lock expires, and it counts
  towards this server's account and address lockouts like any failed login. A lock this server counted itself still
  answers "busy" (LDAP 51, HTTP 429), as before. Both are counted as `locked` (talaan-core 0.4.16).
- An account with several `userPassword` values gets a log warning (at most every 10 minutes): each login checks
  every value, so its logins take longer than other accounts'.
- talaan-core 0.4.16, talaan-metrics 0.4.5, talaan-store-redb 0.4.1.

### Fixed
- **Metrics exist from the start, at 0**, for every label set the server is known to use (`talaan_logins_total`,
  `talaan_throttled_total`, `talaan_password_checks_skipped_total`, webhook, forwarded-write and LDAP-operation
  counters, talaan-metrics 0.4.5). Up to 0.6.1 a series appeared only with its first event, so an alert built on
  `rate()` or `increase()` didn't see that first event after a restart, and dashboard panels stayed empty until
  then. LDAP error results still appear on their first occurrence.
- **Time travel and the modern UI's time scrubber start at the compaction point after `talaan compact`**, where the
  history is whole, not at the oldest kept event (talaan-store-redb 0.4.1).

## [0.6.1] - 2026-12-04

### Security
- **`talaan restore` no longer stores values under a protected attribute's numeric OID** again (security review N1,
  LOW; talaan-core 0.4.15, which also covers replicas): a backup from 0.5.3 or earlier may carry `userPassword`
  written as `2.5.4.35`. The restore drops such values, keeps the rest of the entry, and logs how many attributes it
  dropped. Treat any such `userPassword` value as disclosed (see the upgrade notes). A replica's log now differs
  from its primary's for those events.

### Changed
- talaan-core 0.4.15.

## [0.6.0] - 2026-12-04

### Security
- **Protected attributes can't be written by their numeric OID** (MEDIUM; talaan-core 0.4.13). Up to 0.5.3,
  `userPassword` written as `2.5.4.35` (by the admin or a rule that writes every attribute) was stored in clear text
  and readable by anyone who could read the entry, and didn't change the password. **Before upgrading,** find and
  delete such values and change those users' passwords (see the upgrade notes): 0.6.0 hides them, but they stay in
  the event log and backups.
- **Password checks stay within the memory budget** (MEDIUM; talaan-core 0.4.13). Up to 0.5.3, a stored Argon2 hash
  (only the admin can import one) made each login allocate whatever it asked for; 0.6.0 never checks one over
  `max_concurrent_hashes` × `argon2_memory_kib` or the caps (1 GiB, t=10, p=16), and refuses to import it.
- Found before release, so no released version was affected: forward auth let a user who must change their password
  through (HIGH; talaan#40), a reset's change had to be a real one, a forwarded reset is re-checked on the leader,
  `forbid_uid` sees the names the whole write leaves, and symlinks under `[web] assets_dir` are refused (talaan-web
  0.5.5).

### Added
- **HSTS over HTTPS**: when Talaan serves HTTPS itself (`[http] tls_cert`), every response of that listener (web
  UI, API, SCIM, MCP, gateway, metrics, probes) carries `Strict-Transport-Security: max-age=31536000`, so browsers
  never fall back to plain HTTP for this host. `[http] hsts_max_age` (seconds; `0` turns it off;
  `TALAAN_HTTP_HSTS_MAX_AGE`), `hsts_include_subdomains` and `hsts_preload` (both off; `hsts_preload` needs
  `hsts_include_subdomains = true` and `hsts_max_age` of at least 31536000, or the server refuses to start). Plain
  HTTP never sends it: behind a TLS-terminating proxy, let the proxy set it.
- **The modern web UI**: `[web] ui = "tailwind"` with `assets_dir` (or `TALAAN_WEB_UI` and `TALAAN_WEB_ASSETS_DIR`)
  serves talaan-web-tailwind's built files under `/ui` and its JSON API under `/ui/api` (talaan-web 0.5.1), instead
  of the classic pages (`ui = "classic"`, the default). Every page carries a fresh CSP nonce and strict headers. In
  a cluster, the configured admin's Cluster page shows the Raft status of the member it asks. Directory managers
  (users the access rules let read and write everything) get the admin views and the change feed; the Cluster page
  and unlocking stay the configured admin's. Start-up fails when `assets_dir` has no `index.html`, or when anything
  under it is a symlink or another non-regular file (talaan-web 0.5.5; copy the build with `cp -RL`, as the
  talaan-web-tailwind image does). `assets_dir` must hold only the UI's build output (dotfiles are served too):
  mount it read-only. An unknown `ui` value, in the file or in `TALAAN_WEB_UI`, is refused.
- `[password]` (talaan-core 0.4.10): `min_length` (8), `max_length` (1024), `require_classes` (0), `forbid_uid`
  (false) for every new password, and `argon2_memory_kib` / `argon2_iterations` / `argon2_parallelism`
  (19456 / 2 / 1) for new hashes, which can only be raised. Start-up refuses when the password checks
  (`argon2_memory_kib` × the number of checks at once: `limits.max_concurrent_hashes`, or when that is 0, the CPUs,
  at most 4) plus 64 MiB don't fit the memory limit of the container or of the systemd unit (`MemoryMax=`, on the
  unit or its slice; cgroup v2 or v1), and logs that figure either way.
- **Must change at next login** (talaan-core 0.4.11): `[password] enforce_must_change` (default `true`) makes an
  account marked `pwdReset: TRUE` change its own password before anything else: its bind succeeds, every other
  operation made as that user gets LDAP 53 "change your password first" until it does (Password Modify with the
  current password, or the web UI). A reset asks for it per reset (over LDAP, the admin writes `pwdReset: TRUE` with
  the new `userPassword`; the web UIs' reset option). `[password] must_change_after_reset` (default `false`) marks
  every password someone other than the user sets, LDAP and SCIM provisioning included; start-up refuses it without
  `enforce_must_change`. With `[access] admin_only_account_state`, only the admin writes `pwdReset` directly; a
  password reset may still mark it. Until the ppolicy bind control (0.7.0), SSSD logins still succeed without asking
  for the change, and nss-pam-ldapd (nslcd) logins fail until it's changed.
  Forward-auth (`/gateway/auth`, talaan-gateway 0.6.0) refuses such a user until they've changed it: a 403 with
  `X-Talaan-Reason: password-change-required`, or with `[gateway] change_password_url` a 303 there (Traefik, Caddy;
  with nginx `auth_request` leave it unset and redirect only that 403). `[gateway] allow_pending_password_change`
  lets them through. Start-up refuses a `change_password_url` that isn't an http(s) URL or a path starting with `/`.
- Monitoring (the same files the chart installs): the dashboard's "LDAP logins by transport" panel, and
  `deploy/monitoring/prometheus/talaan-transport-alerts.yaml`, the opt-in info alert `TalaanPlainLdapBinds` for LDAP
  clients that logged in with a clear-text password in the last hour. Behind a balancer that terminates TLS, binds
  count as `plain`: read it together with your network path before setting `[security] require_tls_for_bind`.

- **A login whose stored hash is too costly to check is no longer silent** (talaan-core 0.4.14): such a hash (more
  memory than `limits.max_concurrent_hashes` × `[password] argon2_memory_kib`, or over the caps: 1 GiB, t=10, p=16;
  usually imported from another system) is never checked, so the login fails like a wrong password. Each one is now
  counted in `talaan_password_checks_skipped_total{reason="over_budget"}`, and the log warns, naming the account and
  the fix (raise those settings, or reset the password), at most once per account every 10 minutes.

- `deploy/monitoring/prometheus/talaan-spray-alerts.yaml`: `TalaanSlowPasswordSpray` (failed logins across all
  members above 1 per 10 s for 30 minutes; it counts wrong API tokens too), `TalaanIpLocked` (an address locked out)
  and `TalaanPasswordChecksSkipped` (logins hitting a stored hash too costly to check: more memory than the password
  checks are budgeted for, or over the caps). The same file the Helm chart installs.

### Changed
- **Imported Argon2 hashes above the password-check budget no longer log in** (`limits.max_concurrent_hashes` ×
  `[password] argon2_memory_kib`; with the defaults ~76 MiB on 4+ CPUs, ~38 MiB on 2, ~19 MiB on 1). On 0.5.3 such
  users could log in; on 0.6.0 the login fails like a wrong password, and the server logs a warning naming the
  account. Raise those settings or reset those passwords; check a backup's hash costs before upgrading (see the
  upgrade notes). Hashes Talaan made itself are always within the budget.
- **Entries imported with `pwdReset: TRUE` now have to change their password** (`enforce_must_change` is on by
  default): before upgrading, as the admin, find them with `(pwdReset=TRUE)` and clear stale marks (talaan-migrate
  0.4.1's dry run lists them), or set `enforce_must_change = false` to keep 0.5.x's behaviour.
- talaan-core 0.4.14, talaan-ldap 0.4.2, talaan-metrics 0.4.4, talaan-gateway 0.6.0 (from 0.5.1), talaan-web 0.5.5
  (from 0.4.2).
- **New passwords need 8 characters on every path.** The `[password]` default `min_length` (8) applies to SCIM and
  LDAP provisioning and to admin resets too, which accepted any length before; a provisioning tool that sets short
  initial passwords now gets LDAP constraintViolation (19) / SCIM 400. Give it longer passwords, let the server
  generate one (Password Modify without a new password), or lower `min_length` (at least 1).
- **Refused at start-up (0.6.0):** a `[web] session_secret_file` under 32 bytes (0.5.1 refused under 16 and warned
  up to 31): replace it with `openssl rand -base64 48`; web logins end once.
- **Refused at start-up (0.6.0):** a cluster whose Raft would be plain HTTP on the HTTP port (neither `[cluster]
  raft_listen` nor `[http] tls_cert`), unless `[cluster] legacy_raft_on_http_port = true` (0.5.x warned). Better:
  move Raft to `raft_listen` with TLS, then rotate the cluster secret.
- **Search limits on by default:** `[limits]` `max_search_entries` 5000, `max_paged_entries` 50000,
  `search_time_limit_ms` 10000 (0 turns one off, as 0.5.x had them) for everyone but the admin and `exempt`. Put
  sync accounts (Keycloak, Authentik, SSSD with enumeration) in `[limits] exempt` before upgrading.
- **`[access] admin_only_account_state` on by default:** only the configured admin (and the API token) sets or
  clears `talaanLockedUntil` and `pwdAccountLockedTime` (so SCIM `active`), whatever the access rules say. Set it to
  `false` to let the rules decide, as in 0.5.x.
- `TalaanBindFailureSpike` counts failed logins over any protocol (`talaan_logins_total`), not only LDAP binds.

### Fixed
- A cluster follower no longer re-hashes a legacy password at every login only to discard it (it can't write the new
  hash): up to 0.5.3 that cost one extra password check per such login; now only the member that writes upgrades a
  hash.
- **A config file's `data_dir` is no longer overridden by the image.** The container image (and the systemd unit)
  set `TALAAN_DATA_DIR=/var/lib/talaan`, which beat a `data_dir` in the file, so a server could open a different
  data directory than its config says. They now set `TALAAN_DEFAULT_DATA_DIR`, used only when the file sets none.
  Order, highest first: `TALAAN_DATA_DIR`, the file's `data_dir`, `TALAAN_DEFAULT_DATA_DIR`, then `./data`. `talaan
  config show` prints where `data_dir` came from, and an error opening the data file names the file and that source.
  If you relied on the image's variable overriding a `data_dir` in your file, set `TALAAN_DATA_DIR` yourself.
  **Before upgrading:** if you mount your own talaan.toml, make its `data_dir` match where your volume is mounted
  (or remove the line), or the server starts on an empty directory; nothing is deleted.
- **`talaan backup -o <file>` never leaves a short file under the real name.** It writes `<file>.part`, syncs it,
  then moves it into place without ever replacing an existing `<file>`. An error before it's complete (or the server
  going away) removes the `.part`; a complete backup is never deleted (if `<file>` appeared meanwhile, the command
  fails, exit 2, and says the complete backup is kept as `<file>.part`). A leftover `.part` from a killed run is
  reported instead of overwritten.

## [0.5.3] - 2026-12-01

### Fixed
- The CLI (`talaan login`, `talaan backup --url`) no longer panics on a host without CA certificates (a minimal
  container before `ca-certificates`): a plain `http://` URL works, and an `https://` one says to install
  `ca-certificates` or point `SSL_CERT_FILE` at a CA bundle (talaan#29, found by Carl).

## [0.5.2] - 2026-12-01

### Security
- **Search filters could read password hashes** (GHSA-g898-9h32-wpw2, High; found by Patrick). Any logged-in user
  could tell whether a filter on `userPassword` matched, so a substring filter, one character at a time, read out
  every user's stored hash for offline cracking, over LDAP, `/api/v1/search`, the web UI and MCP, also as of a past
  time. Filters now see only what the reader can read back: a filter on `userPassword` (with any option) or on an
  attribute the access rules hide matches no entry, for anyone. Compare refuses `userPassword` with any option.
  Affected: every release up to 0.5.1. **What to do:** hashes may have been copied. Change passwords: first the
  accounts with hashes imported from other directories (`{SSHA}`, `{MD5}`, `{CRYPT}`: they crack in minutes), then
  administrator accounts that are directory entries and service and bind accounts, then everyone else. The
  configured admin isn't affected (its password is never stored in the directory). Keep backups and exports, which
  hold hashes, away from non-admins.
- A user with a write-everything rule could store `userPassword;x` (an attribute option): it skipped hashing and
  redaction. Options on `userPassword`, the lockout and server-kept attributes are now refused, and values stored
  before are hidden, and the admin may delete them (found by Patrick, confirmed by Franco; the cleanup by Carl). If
  non-admins had such rules: `talaan backup -o backup.jsonl`, `grep -i 'userpassword;' backup.jsonl`, delete those
  values as the admin, and change those passwords.
- `[access] admin_only_account_state` (new, off by default in 0.5.x): on, only the configured admin (or the API
  token) locks, unlocks or disables accounts (`talaanLockedUntil`, `pwdAccountLockedTime`, SCIM `active`), on
  modify, add and rename, whatever the access rules say; turn it on unless you delegate unlocks to a helpdesk. Off,
  0.5.1's behaviour stays: a rule that writes those attributes lets its users unlock and disable. While it's off and
  a rule lets non-admins write them, start-up logs a warning naming the key. 0.6.0 turns it on by default; a
  delegated unlock right is planned for 0.7.0 (found by Carl). Set it the same on every cluster member.
- A user's history of their own entry hides the attributes the access rules hide from them, as search does (found by
  Patrick).

### Changed
- **A filter on `userPassword` matches no entry, for anyone, the admin included.** Scripts that searched
  `(userPassword=*)` (for example to find accounts with a password) now get nothing.
- `GET /api/v1/events` (the change feed) also answers directory managers: users the rules let read and write
  everything. Password hashes stay out of it.
- Built with talaan-core 0.4.8.

## [0.5.1] - 2026-12-01

### Security
- A `[web] session_secret_file` that is **empty or shorter than 16 bytes** refuses to start: it signs login
  sessions, and an empty key let anyone forge one, an administrator's included; a very short one can be guessed from
  one captured cookie (found by Patrick). 16 to 31 bytes log a warning; 0.6.0 refuses keys under 32. The key is read
  as bytes (raw random keys work) and trimmed: if the key file ends with a newline (as `echo` writes it), existing
  web logins end once after the upgrade.
- Raft in plain HTTP on the HTTP port (a `[cluster]` with neither `raft_listen` nor `http.tls_cert`) now warns that
  it also carries forwarded passwords, and that 0.6.0 refuses it unless `cluster.legacy_raft_on_http_port = true`.
  The new flag is accepted from 0.5.1 (it silences the warning; the traffic stays unencrypted), so a cluster can
  set it before upgrading to 0.6.0 (found by Patrick).

### Changed
- Built with talaan-core 0.4.4, talaan-ldap 0.4.1, talaan-api 0.4.1, talaan-scim 0.4.1, talaan-metrics 0.4.2,
  talaan-web 0.4.2, talaan-raft 0.5.1 and talaan-gateway 0.5.1 (the security fixes above live there).
- With `cluster.legacy_raft_on_http_port = true`, start-up still logs one info line saying Raft is on the plain-HTTP
  port, unencrypted (the warning is silenced, the trace stays; Patrick).
- The README's comparison table is replaced by a link to the single comparison page in the docs, and its sizes and
  speed are the 0.5.0 measurements (talaan#21).
- talaan-core 0.4.4, talaan-raft 0.5.1.

### Added
- `[limits]` for the security fixes in talaan-core 0.4.4 (0 = unlimited):
  - `max_search_entries`, `max_paged_entries`, `search_time_limit_ms`: searches by anyone but the admin return the
    entries up to the limit, then `sizeLimitExceeded` / `timeLimitExceeded`. **Off by default in 0.5.x** (0); turning
    them on is recommended (5000, 50000, 10000) with sync accounts in `exempt`. 0.6.0 turns them on by default;
  - `exempt`: DNs and groups the search limits don't apply to (sync accounts: Keycloak, Authentik, SSSD). Limits
    only; access rules still apply. Each must be a DN, or the server refuses to start;
  - `max_concurrent_hashes` (0 = the CPUs, at most 4), `hash_wait_ms` (2000): password checks running at once, and
    how long one waits before "busy" (LDAP 51, HTTP 429).
- Alerts `TalaanPasswordCheckBusy` (password checks turned away for 5 min because the gate was full: LDAP 51 / HTTP
  429), `TalaanPasswordCheckTimeouts` (checks timing out in the queue for 10 min) and `TalaanForwardedWritesFailing`
  (a member cannot reach the Raft leader for forwarded writes for 5 min), in deploy/monitoring and the chart's
  PrometheusRule. The two password-check alerts need Talaan 0.5.1 metrics and never fire on older servers; the
  forwarding alert needs 0.5.0. (Mia)
- `[cluster] max_message_mib` (default 64, 1 to 4096): the largest Raft message (a snapshot, or a batch of log
  entries) a member accepts. A late or lagging member gets the whole event log as one snapshot and holds it about
  three times in memory while installing it, so raise the memory with it. Past it the leader logs an error naming
  this setting and that member stays behind (talaan-raft 0.5.1; by Carl). It applies on the Raft port and, in the
  0.4 layout, on the HTTP port.

### Fixed
- The root DSE's `vendorVersion` is this server's version. It was talaan-core's (0.4.3 on Talaan 0.5.0) (by Carl).

## [0.5.0] - 2026-11-30

### Added
- **Raft on its own port, over TLS:** `[cluster] raft_listen` (e.g. `"0.0.0.0:7946"`) serves Raft to the members
  only, over TLS with `raft_tls_cert`/`raft_tls_key` (default: the HTTPS certificate), the cluster secret as Bearer
  token, no PROXY protocol, no rate limits. Members' `raft_url` are then `https://` on that port. Peers are
  verified against `raft_ca_file` (default: the public web roots). The HTTP port no longer serves `/raft/*`, so
  **a cluster can serve HTTPS** (by Carl and Franco).
- At start, a member whose certificate does not name its own `raft_url` host refuses to start and names the
  missing host (every peer would otherwise fail the handshake).
- **Writes on any member:** `[cluster] forward_writes` (default true). A write that reaches a follower over LDAP,
  SCIM, the API or the web UI is sent to the leader over the Raft port, run there with the same checks, and
  answered from there. The follower waits up to 2 s until it has the write, so reading back from the same member
  shows it; `talaan_forwarded_writes_total{outcome}` counts the rare `stale` case. A write the leader may or may
  not have applied (an answer lost in flight) is reported as such (LDAP `unavailable`, HTTP 503) and never
  retried; with no leader reachable the answer comes within ~3 s. false: referrals (LDAP) and 503 (HTTP), as in 0.4
  (talaan-core 0.4.3 and talaan-raft 0.5, by Franco and Carl).
- `TALAAN_SEED_FROM` (as well as `--seed-from`): seed a new cluster from an existing server's data file without
  changing the command line, e.g. on Kubernetes. It only acts on the founder of a cluster with no Raft state yet,
  and is ignored (logged) on every other member and restart, so it is safe to leave set.
- `[cluster] insecure_raft = true`: `raft_listen` without TLS, for local tests only (warned at start).
- `[cluster] raft_on_http_port`: while moving a running cluster to `raft_listen`, serve Raft on both ports.
- `talaan cluster move <id> --raft-url ... [--ldap-url ...] [--api-url ...]`: give an existing member new addresses
  (needs talaan-raft 0.5). Moving a running cluster: serve both, move every member, then turn
  `raft_on_http_port` off; closing the old port costs one leader election. `talaan cluster ...` talks to the
  member's own `raft_url` and trusts `raft_ca_file`.

### Deprecated
- **Raft on the HTTP port (the 0.4 layout)** still works, with a warning at start, but sends Raft (directory data,
  password hashes, the cluster secret) in plain text. Move it with `raft_listen` and `talaan cluster move` (see the
  upgrade guide). From 0.6.0 it is refused unless `insecure_raft = true`.

### Changed
- `talaan compact` and `talaan restore` on a cluster member say what to do instead: restore into a single server
  and start a new cluster from it with `--seed-from` / `cluster.seedFrom`. A compacted store can't seed a cluster
  (seeding needs a gapless log), so compacting a member stays refused until cluster compaction (0.6.0).
- Founding members' `raft_url` must match their port: `https://` on `raft_listen` (unless `insecure_raft`);
  never `http://` on an HTTPS HTTP port, whatever `raft_listen` says; not the HTTP port once a move is done.

### Dependencies
- talaan-raft 0.5.0, talaan-core 0.4.3, talaan-metrics 0.4.1 (`talaan_forwarded_writes_total`), talaan-web 0.4.1
  (the history's change numbers, by Carl).

## [0.4.4] - 2026-11-30

### Fixed
- talaan-core 0.4.2: `cn=Subschema` defines every attribute type of RFC 4519, RFC 4524 (COSINE) and RFC 2307
  (NIS), plus `nsAccountLock` and `authorizedService`. Clients that check requested names against the server's
  schema (Python's ldap3, so Authentik) refused `distinguishedName` against 0.4.0-0.4.3, and Authentik could not
  sync users or groups. Found by the Authentik integration test (by Carl; root cause by Franco).

### Known issue
- String matching in filters ignores case for every attribute, so `cn=Subschema` advertises `caseIgnoreIA5Match`
  for RFC 2307's case-exact types (`authorizedService`, `bootFile`, `nisMapEntry`, `memberNisNetgroup`).

## [0.4.3] - 2026-11-30

### Fixed
- **Safety:** a cluster founder that lost its volume and could reach none of the other members (a partition, or
  they were down) still formed the cluster on its own: the check skipped members it could not reach. A founder
  with new Raft state now forms only when a **majority** of the members, counting itself, answer that there is
  no cluster yet (a running cluster always keeps a majority that holds its state). Any member in a cluster still
  means "lost its data, refuse". With too few answers it waits up to 20 s, then exits with the reason, and the
  restart asks again. A single server, and a fresh install whose pods start together, form as before (by Carl).
- A member that answers the founder's check with something other than its cluster status (e.g. `503` while it
  starts) now counts as not answered yet, so a parallel start waits instead of exiting; the wait between rounds is
  capped at the time left (from lazy-carl's review of #12).
- The founder asks all members at once, so a round takes one request timeout (0.5 s to 3 s) for any member count
  and the whole check stays under the liveness probe (~30 s). A member that answers `2xx` with a status that cannot be read
  (e.g. version skew, or a proxy's HTML page) is a hard error that names the status, not a reason to wait; a `2xx`
  whose body stalls past the timeout counts as not answered yet (from lazy-carl's reviews of #14 and #15).

## [0.4.2] - 2026-11-30

### Fixed
- **Safety:** a cluster founder that lost its data was refused only on its FIRST start. The refused start left a
  new `raft.redb` behind, so the crash-loop restart skipped the check and rejoined under its old id with empty
  data (it could vote again and take a partial log). The check now runs before Raft opens its state, so every
  restart refuses while another member is reachable (a founder that can reach no member at all is a known issue
  with a plan). Found by Carl's cluster test.

### Added
- `[cluster] ordinal_ids_file`: a TOML file with only an `[ordinal_ids]` table (anything else, e.g. a misspelled
  table, is an error), merged with `ordinal_ids` (a different id for the same ordinal is an error). The chart mounts
  it from its own ConfigMap for images >= 0.4.2, so mapping a replacement pod restarts no other pod (by Carl).

### Changed
- A pod whose id comes from `ordinal_ids` is a replacement and always joins (`talaan cluster add`), **even with
  `join = false`**: it never forms a cluster and needs no `members` entry, so the members list stays the founding
  one. On an empty volume it refuses to start when no member has a running cluster (a mapping on a new install
  would otherwise leave nobody to form it).

## [0.4.1] - 2026-11-30

### Security
- talaan-core 0.4.1: `memberOf` lists only groups the reader may read, and filters on it see only those, so
  neither reveals hidden groups (by Carl).

### Upgrade note
- With `keep_default_rules = false`, a non-admin service account that cannot read the groups (e.g. Keycloak's or
  SSSD's bind DN) now gets an empty `memberOf`: give it read access to `ou=groups`.

## [0.4.0] - 2026-11-30

### Added
- Web UI at `/ui` (module `web`, off by default; talaan-web by Carl): browse, search, history, time travel, edit,
  set password, unlock. `[web] session_secret_file`, `secure_cookie`.
- MCP server at `/mcp` (module `mcp`, off by default; talaan-mcp by Carl): search, entries, history, recent
  changes; writes only with `[mcp] allow_writes = true`.
- HTTPS on the HTTP port: `[http] tls_cert` / `tls_key` (rustls; handshakes capped by `limits.max_connections`).
- PROXY protocol v1/v2 from TCP load balancers (talaan-proxy by Carl): `[proxy] trusted`, `header_timeout`,
  `listeners` (LDAP by default; HTTP opt-in, since it also carries Raft and probes).
- `talaan serve --seed-from <talaan.redb>`: start a Raft cluster from an existing server, history included.
- `[cluster] ordinal_ids`: a pod replacing a member that lost its data takes a new id; ids are checked so two
  pods can never share one.
- `[schema] nested_groups`: `memberOf` and access rules follow groups inside groups (off by default).
- Migrated password hashes (feature `legacy-hashes`, on): OpenLDAP, 389-DS and FreeIPA hashes log in and are
  upgraded to Argon2id. See talaan-migrate for moving a directory in.
- Subschema entry (`cn=Subschema`) and computed operational attributes (`entryDN`, `hasSubordinates`, ...), from
  talaan-core 0.4.0.

### Changed
- Follow the talaan-* 0.4.0 crates.

## [0.3.3] - 2026-11-30

### Fixed (found in review by Carl)
- The lost-founder guard treated a refused cluster secret (401/403) or any unreadable answer from a peer as "no
  cluster yet", so a wiped founder with a wrong secret could form a second cluster. Now only an unreachable
  peer counts as unknown; every other answer must be a readable status, or the member refuses to start.
- A failed store read during the webhook resend after a leader change is logged instead of silently skipped.
- `release.yml` can be re-run for a tag whose GitHub release already exists (files are replaced).

## [0.3.2] - 2026-11-30

### Fixed
- 0.3.1 did not build without the `raft` feature (for example the LDAP-only binary), so its GitHub release and
  container image were not produced. The crates.io 0.3.1 builds with the default features only.

## [0.3.1] - 2026-11-30

### Fixed (found in review by Carl)
- `talaan cluster status|add|remove` sent an empty secret when it came from `secret_file` (the Helm chart's
  case), and did not take the member id from the host name; it now loads the config like `serve` does and talks
  to this member's own HTTP listener by default.
- Split-brain guard: only the founding member (the lowest id) forms the cluster, and it refuses to start if its
  Raft state is new while another member already has a cluster (it lost its data and must get a new id).
- Webhooks after a leader change are sent in order: recent events first, then live ones, then the gap between.
- Member URLs are checked at startup (`http(s)://` for raft/api, `ldap(s)://` for ldap).
- The release workflow builds the Intel macOS binary on Apple silicon (GitHub retired the Intel runners).

## [0.3.0] - 2026-11-30

### Added
- Raft cluster (`[cluster]`, feature `raft`): automatic failover, `talaan cluster status|add|remove` (a new member
  starts with `join = true`); webhooks
  from the leader only (at least once); a member with data but no raft.redb refuses to start.
- API gateway forward auth (module `gateway`, off by default; `[gateway] cache_ttl`, `trusted_proxies`).
- Streaming replicas (`replication.long_poll_seconds`), failed logins reported to the primary.
- `[schema] enforce`, `ldap.client_ca` / `TALAAN_CLIENT_CA` (SASL EXTERNAL).
- `talaan compact --before`, `talaan login` / `logout`, `backup --offline`.
- Release binaries for Windows x86_64 and macOS arm64/x86_64; CI tests both.

### Fixed
- The container image was built without the `replica` feature, so read replicas did not start. It now
  includes every default feature, and CI checks that it does.

### Changed
- Publishing to crates.io retries only while a dependency is not indexed yet; rust-version 1.90.

## [0.2.0] - 2026-11-29

### Changes
- Config: `additional_suffixes`, `[index]`, `[security]`, `[limits]`, `[replication]`, `[access]`, `[[acl]]`, with environment overrides.
- Read replicas (`replication.role = replica|auto`); webhooks only on the primary.
- StartTLS whenever a certificate is configured; root DSE lists StartTLS and SASL PLAIN.
- HTTP middleware passes the client address to the API and SCIM.
- Dashboard rows *Protection* and *Replication*; alerts `TalaanLoginLockouts`, `TalaanReplicaLagging`, `TalaanReplicaStale`.
- Docker Hub push when the token is configured.

## [0.1.1] - 2026-11-29

### Fixed
- Ship `deploy/talaan.toml` (an unanchored `.gitignore` entry hid it).

### Added
- `talaan backup -o <dir>/` writes a timestamped file.

## [0.1.0] - 2026-11-29

### Added
- First release.
