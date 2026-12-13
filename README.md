# Talaan

*Talaan* (Tagalog: a register, a record book) is a lightweight LDAPv3 directory server
that remembers everything. Every change is kept in an append-only log, so you can ask the
directory what it looked like at any moment, see who changed an entry and when, and
restore to any point in time.

- **Small:** one binary of 15.0 MiB with every module (7.8 MiB LDAP and LDAPS only; Linux x86_64,
  0.6.2), 29–34 MiB of memory at idle, no database or runtime to install.
- **Real LDAP:** bind (simple, SASL PLAIN and EXTERNAL), search with indexes and paged results,
  add, modify, delete, rename, compare, WhoAmI, Password Modify, LDAPS and StartTLS, referrals,
  a subschema entry.
- **Fast:** about 17,000 searches/s on a busy 2-core host, the same at 1,000 or 10,000 users
  ([how we measured](https://talaan-dev.github.io/docs/performance/benchmarks.html)).
- **Grows with you:** read replicas, a Raft cluster with automatic failover, several domains,
  access rules, login lockout and rate limits, PROXY protocol behind load balancers.
- **Web UIs and an MCP server** (optional): browse, search, edit and travel back in time from a
  browser, with the classic UI or the modern one (0.6.0: an org chart, each person's own page and
  password change, and for directory managers a time slider), or let an AI assistant read the directory.
- **Easy to move to:** `talaan-migrate` brings users and groups from OpenLDAP, 389-DS, FreeIPA or
  Active Directory, and users keep their passwords (except from AD).
- **SCIM 2.0 on the same data:** a user created over SCIM logs in over LDAP right away.
- **Modular:** each feature is a separate crate, picked at build time and switched on or
  off in the config.

![The modern web UI's org view as a directory manager sees it: who reports to whom, with a time slider below that steps back through every change](docs/images/web-ui-org.png)

*The optional modern web UI (0.6.0), as a directory manager sees it. [Choosing a web UI](https://talaan-dev.github.io/docs/guides/choosing-a-web-ui.html).*

## How it compares

Talaan keeps every change: an LDAP client that can send a control searches the live directory as
of a past time; you can read an entry's history and restore to a point in time. A side-by-side
comparison with OpenLDAP,
389 DS / FreeIPA, Active Directory, lldap, Kanidm, glauth and ApacheDS, each claim linked to that
project's own documentation, is in
[Why Talaan](https://talaan-dev.github.io/docs/about/what-makes-us-different.html).

### Time travel from a normal LDAP client

Talaan registers a search control, `2.25.203361157072571637504597907948600948491`. Its value
is a log sequence number or an RFC 3339 time. OpenLDAP's `ldapsearch` base64-decodes the value
of `-e`, so encode it:

```sh
ldapsearch -H ldap://localhost:3389 -D cn=admin,dc=example,dc=org -W \
  -b dc=example,dc=org -e "2.25.203361157072571637504597907948600948491=$(printf %s 2026-11-29T10:00:00Z | base64)" \
  '(uid=juan)'
```

Or over HTTP: `GET /api/v1/search?filter=(uid=juan)&asOf=2026-11-29T10:00:00Z`.

## Quick start

```sh
docker run -d --name talaan -p 3389:3389 -p 8080:8080 -v talaan:/var/lib/talaan \
  -e TALAAN_ADMIN_PASSWORD='a-long-admin-passphrase' ghcr.io/talaan-dev/talaan:0.7.1
ldapwhoami -H ldap://localhost:3389 -D cn=admin,dc=example,dc=org -w 'a-long-admin-passphrase'   # once it's up
ldapsearch -H ldap://localhost:3389 -D cn=admin,dc=example,dc=org -w 'a-long-admin-passphrase' -b dc=example,dc=org
```

On first start Talaan creates the suffix entry and `ou=people` and `ou=groups` under it. Next:
[first steps](https://talaan-dev.github.io/docs/guides/first-steps.html). To build from source:
`cargo build --release`, then run `./target/release/talaan` (data in `./data`).

## Deploy

**Host (systemd).** Download a release binary (or build it), copy it to `/usr/local/bin/talaan`,
[deploy/talaan.toml](deploy/talaan.toml) to `/etc/talaan/talaan.toml`, put the admin password
in `/etc/talaan/admin-password` (mode 0600), then install
[deploy/systemd/talaan.service](deploy/systemd/talaan.service). The unit runs as a dynamic
user, gets the password through `LoadCredential`, and is sandboxed.

**Container.**

```sh
docker run -p 3389:3389 -p 8080:8080 -v talaan:/var/lib/talaan \
  -e TALAAN_ADMIN_PASSWORD='a-long-admin-passphrase' ghcr.io/talaan-dev/talaan
```

The image is distroless and runs as non-root. Images built in CI carry an SPDX SBOM and
SLSA provenance attestations and are signed with Sigstore (`cosign verify`). For a smaller
image, pick modules: `docker build --build-arg FEATURES=ldaps,metrics .`

**Kubernetes (Helm).**

```sh
kubectl create secret generic talaan --from-literal=admin-password='...' --from-literal=api-token="$(openssl rand -hex 32)"
helm install talaan oci://ghcr.io/talaan-dev/charts/talaan --set suffix='dc=example\,dc=org'
```

The chart lives in [talaan-dev/helm-charts](https://github.com/talaan-dev/helm-charts).

The chart has a StatefulSet with a volume, HTTP probes, a restricted security context, and an
optional Prometheus Operator `ServiceMonitor`.

## Modules

Pick modules at build time with Cargo features, switch them at run time in `[modules]`:

```sh
cargo build --release --no-default-features --features ldaps,metrics
talaan config enable monitoring metrics
talaan config disable scim
talaan config show
```

| Module | Crate | What it adds |
|---|---|---|
| (always) | `talaan-core`, `talaan-store-redb`, `talaan-ldap` | the directory, its log, LDAP |
| `ldaps` | `talaan-ldap` (tls) | LDAPS listener (rustls) |
| `api` | `talaan-api` | `/api/v1/search`, `/history`, `/events`, `/backup` |
| `scim` | `talaan-scim` | `/scim/v2/Users`, `/Groups` |
| `metrics` | `talaan-metrics` | `/metrics` (OpenMetrics, Prometheus) |
| `webhooks` | `talaan-webhook` | CloudEvents 1.0 webhooks, HMAC-SHA256 signed |
| `otlp` | `talaan-otel` | OpenTelemetry traces over OTLP/HTTP |
| `replica` | `talaan-replica` | read replicas that stream the primary's log |
| `raft` | `talaan-raft` | a Raft cluster with automatic failover (`[cluster]`) |
| `gateway` | `talaan-gateway` | `/gateway/auth`: forward auth for API gateways (off by default) |
| `web` | `talaan-web` | `/ui`: the web UI (off by default) |
| `mcp` | `talaan-mcp` | `/mcp`: an MCP server for AI assistants (off by default) |
| `legacy-hashes` | `talaan-core` | password hashes migrated from OpenLDAP, 389-DS, FreeIPA |

Any HTTP module also adds `/livez` and `/readyz`. `/readyz` returns 503 on a clustered member until it knows a
leader and has caught up to the leader's commit index.

## Monitoring

Ready-made Grafana dashboard and Prometheus alerts, checked against a real Prometheus:

- [deploy/monitoring/grafana/talaan-overview.json](deploy/monitoring/grafana/talaan-overview.json):
  throughput, latency percentiles and heatmap, errors, failed binds, LDAP logins by transport, writes, webhooks,
  resources
- [deploy/monitoring/prometheus/talaan-alerts.yaml](deploy/monitoring/prometheus/talaan-alerts.yaml):
  down, error ratio, slow searches, bind-failure spikes, webhook failures
- [deploy/monitoring/prometheus/talaan-spray-alerts.yaml](deploy/monitoring/prometheus/talaan-spray-alerts.yaml):
  a slow password spray across the cluster, an address locked out, logins hitting a stored hash too costly to
  check (0.6.0)
- [deploy/monitoring/prometheus/talaan-transport-alerts.yaml](deploy/monitoring/prometheus/talaan-transport-alerts.yaml)
  (opt-in, 0.6.0+): LDAP logins with clear-text passwords, the evidence before `[security] require_tls_for_bind`

On Kubernetes the Helm chart installs both (`grafanaDashboard.enabled`, `prometheusRule.enabled`).

Talaan uses the mimalloc allocator. Where memory matters more than speed, set
`MIMALLOC_PURGE_DELAY=0`: idle memory dropped from about 33 MB to 13 MB on v0.2, at some search throughput.

## Backup and restore

The backup is the event log itself (JSON Lines, password hashes included, file mode 0600).

```sh
talaan backup -o backup.jsonl                                   # offline, server stopped
talaan backup -o backup.jsonl --url http://talaan:8080 -u admin -p '...'   # online
talaan restore --backup-file backup.jsonl                       # into an empty data_dir
talaan restore --backup-file backup.jsonl --until 2026-11-29T10:00:00Z     # point in time
```

## Compaction

`talaan compact --before <seq|time> --yes` removes history before a sequence number, or at and before an
RFC 3339 time. It is one-way: take a backup first. Time travel below the cut is refused afterwards.

On a standalone server, stop the server and run the command against its data directory.

On a cluster member, the command runs against the member's own cluster secret and the leader does the
work: it cuts the history in windows, the same cut on every member, and the command prints progress until
the cut is done. When the last window is cut, the command waits for the cut's snapshot to be written (up to 30
minutes; on slow storage this can take a while). If it is still not written by then, the cut itself is complete and
running the same command again finishes it. A time is resolved once, on the leader. It is admin only: the cluster secret is the only
credential, and the certificate listener (`cluster.auth = "certs"` or `"both"`) refuses it, so the command
runs only while the cluster uses `cluster.auth = "secret"`. A cluster in certificate mode switches back to
`"secret"` to compact (stop every member, change the setting, start them; then switch back the same way). A member that
is not the leader answers 409 with the leader's address, and the command retries there. It follows that
address only when it is a configured member's raft URL or a member in the membership that the member it
asked reports; any other address is refused and never contacted.

```sh
talaan backup -o backup.jsonl                                   # first
talaan compact --before 2026-11-29T10:00:00Z --yes              # on a cluster member
```

## Configuration

A TOML file ([example](deploy/talaan.toml)), with environment variables on top:

| Variable | Setting |
|---|---|
| `TALAAN_CONFIG` | config file path (default `./talaan.toml` if present) |
| `TALAAN_SUFFIX` | `suffix` |
| `TALAAN_DATA_DIR` | `data_dir` (overrides the file) |
| `TALAAN_DEFAULT_DATA_DIR` | `data_dir` when the file sets none (the image and the systemd unit set `/var/lib/talaan`); else `./data` |
| `TALAAN_ADMIN_DN` | `admin_dn` (default `cn=admin,<suffix>`) |
| `TALAAN_ADMIN_PASSWORD`, `TALAAN_ADMIN_PASSWORD_FILE` | admin password, at least 12 characters |
| `TALAAN_API_TOKEN`, `TALAAN_API_TOKEN_FILE` | Bearer token for API/SCIM, at least 32 characters |
| `TALAAN_LDAP_LISTEN`, `TALAAN_LDAPS_LISTEN` | listeners |
| `TALAAN_TLS_CERT`, `TALAAN_TLS_KEY` | PEM files for LDAPS |
| `TALAAN_HTTP_TLS_CERT`, `TALAAN_HTTP_TLS_KEY` | PEM files for HTTPS on the HTTP port |
| `TALAAN_HTTP_HSTS_MAX_AGE` | `[http] hsts_max_age`: Strict-Transport-Security over HTTPS, seconds (default one year, `0` off) |
| `TALAAN_CLIENT_CA` | CA for client certificates (SASL EXTERNAL) |
| `TALAAN_WEB_SESSION_SECRET_FILE` | key that signs web UI sessions: at least 32 bytes (`openssl rand -base64 48`) |
| `TALAAN_HTTP_LISTEN` | HTTP listener |
| `TALAAN_WEBHOOK_URL`, `TALAAN_WEBHOOK_SECRET` | one webhook target |
| `TALAAN_LOG`, `TALAAN_LOG_FORMAT` | log filter (`info`, `debug`…), `json` or `text` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` and other `OTEL_*` | OTLP export; setting the endpoint enables it |

HTTP clients authenticate with `Authorization: Bearer <api token>` or HTTP Basic with a
directory login (`admin`, a `uid`, or a full DN).

Paged LDAP searches carry a signed cookie. In a cluster, set `[ldap] paging_key_file` to the same key file on
every member, so a cookie from one member works on any other. Create it once and copy it to each member:

```sh
openssl rand -base64 48 > /etc/talaan/paging.key
chmod 600 /etc/talaan/paging.key
```

On Unix Talaan refuses a file readable by other users or writable by its group (0400, 0600 and a Kubernetes `fsGroup` mount's 0440 are fine), and a key under 32 bytes. Unset, a
single server uses a random key per process, so paged searches end at restart. The key is never logged.

## Security and access

Access rules per subtree, subject and attribute; login lockout per account and per address;
per-IP rate limits and connection caps; StartTLS and require-TLS-for-passwords. Without
rules, logged-in users read everything (never secrets) and change their own password (with
Password Modify and the current password; a plain modify of your own `userPassword` is refused
from 0.5.1). At most a few password checks run at once, within a memory budget. From 0.6.0,
[search limits](https://talaan-dev.github.io/docs/guides/configuration.html#limits-051) are on by
default, only the admin locks, unlocks or disables accounts, and new passwords follow
[password rules](https://talaan-dev.github.io/docs/guides/security.html#password-rules), with an optional
"must change at next login". See the [documentation](https://talaan-dev.github.io/docs/) and the
[security advisories](https://talaan-dev.github.io/docs/reference/security-advisories.html).

## Standards

LDAPv3 (RFC 4510–4519), LDAP filters (RFC 4515), WhoAmI (RFC 4532), SCIM 2.0
(RFC 7643/7644), HTTP problem details (RFC 9457), HTTP Basic (RFC 7617), OpenMetrics,
OpenTelemetry OTLP, CloudEvents 1.0, OCI images, Helm, systemd, SPDX SBOM, SLSA provenance,
Sigstore, OpenSSF Scorecard.

## Repositories

Talaan is a set of small crates, one repository each, linked by git tags:

| Repository | What it is |
|---|---|
| [talaan](https://github.com/talaan-dev/talaan) | this repo: the server binary, CLI, Dockerfile, systemd unit |
| [talaan-core](https://github.com/talaan-dev/talaan-core) | domain model and use cases (no I/O) |
| [talaan-store-redb](https://github.com/talaan-dev/talaan-store-redb) | event log + current entries on redb |
| [talaan-ldap](https://github.com/talaan-dev/talaan-ldap) | LDAPv3 wire protocol |
| [talaan-api](https://github.com/talaan-dev/talaan-api) | history, change feed, time-travel search, backup |
| [talaan-scim](https://github.com/talaan-dev/talaan-scim) | SCIM 2.0 |
| [talaan-metrics](https://github.com/talaan-dev/talaan-metrics) | Prometheus / OpenMetrics |
| [talaan-webhook](https://github.com/talaan-dev/talaan-webhook) | CloudEvents webhooks |
| [talaan-otel](https://github.com/talaan-dev/talaan-otel) | OTLP traces |
| [talaan-replica](https://github.com/talaan-dev/talaan-replica) | read replicas (streaming) |
| [talaan-raft](https://github.com/talaan-dev/talaan-raft) | Raft cluster with automatic failover |
| [talaan-gateway](https://github.com/talaan-dev/talaan-gateway) | forward auth for API gateways |
| [talaan-web](https://github.com/talaan-dev/talaan-web) | the web UI |
| [talaan-mcp](https://github.com/talaan-dev/talaan-mcp) | the MCP server |
| [talaan-proxy](https://github.com/talaan-dev/talaan-proxy) | PROXY protocol for TCP load balancers |
| [talaan-migrate](https://github.com/talaan-dev/talaan-migrate) | move from OpenLDAP, 389-DS, FreeIPA, AD or LDIF (and back) |
| [helm-charts](https://github.com/talaan-dev/helm-charts) | the Helm chart |
| [talaan-e2e](https://github.com/talaan-dev/talaan-e2e) | end-to-end tests and the load test |
| [docs](https://github.com/talaan-dev/docs) | the documentation ([talaan-dev.github.io/docs](https://talaan-dev.github.io/docs/), mdBook) |

To work on a module and the server together, point Cargo at your local checkout without
editing `Cargo.toml`, in `.cargo/config.toml` (not committed):

```toml
[patch."https://github.com/talaan-dev/talaan-core"]
talaan-core = { path = "../talaan-core" }
```

## Documentation and status

- [Documentation](https://talaan-dev.github.io/docs/)
- [How Talaan compares](https://talaan-dev.github.io/docs/about/what-makes-us-different.html) with
  OpenLDAP, 389 DS, Active Directory, lldap, Kanidm and others
- [Security advisories](https://talaan-dev.github.io/docs/reference/security-advisories.html), and
  how to report a vulnerability: [SECURITY.md](SECURITY.md)

Full documentation, including integrations (Keycloak, Entra ID, Okta, Grafana, SSSD, ...),
replication, speed tests and every known issue with its plan:
<https://talaan-dev.github.io/docs/>. Changes: [CHANGELOG.md](CHANGELOG.md).

## License

Apache-2.0
