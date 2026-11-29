# Talaan — plan

*Talaan* (Tagalog: register, record book). A lightweight, memory-safe directory
server: LDAPv3 + SCIM 2.0 over one event-sourced store.

## Why

Existing servers make you pick: full LDAP in C with painful ops (OpenLDAP, 389 DS),
or modern and light but partial LDAP (lldap: users/groups only; Kanidm: read-only
LDAP). Talaan aims for full LDAPv3 read/write, one binary, config in Git, every
change in an append-only log.

## What makes it different

1. **Time travel**: any search can run against the directory as of a past log position or
   time, through an LDAP control (OID `2.25.203361157072571637504597907948600948491`,
   minted under the X.667 UUID arc so it needs no registration) or `?asOf=` over HTTP.
2. **History built in**: who changed an entry, when, and its state after each change.
3. **Point-in-time restore**: a backup is the log; restore replays it up to `--until`.
4. **Two protocols, one store**: full LDAP read/write and SCIM 2.0 on the same entries.

## Architecture (DDD, hexagonal, one crate and one repository per adapter)

```
crates/
  talaan-core        domain (dn, entry, filter + RFC 4515 parser, event, password)
                     application (Directory use cases, ports: EntryStore, EventSink, Observer)
  talaan-store-redb  EntryStore on redb: event log + projection in one transaction
  talaan-ldap        LDAPv3 wire adapter; `tls` feature for LDAPS
  talaan-api         history, change feed, time-travel search, backup export
  talaan-scim        SCIM 2.0 Users and Groups
  talaan-metrics     Observer + EventSink -> OpenMetrics
  talaan-webhook     EventSink -> CloudEvents webhooks
  talaan-otel        tracing layer -> OTLP/HTTP
  talaan             composition root and CLI; Cargo features pick the crates
```

Each crate is its own repository under github.com/talaan-dev, versioned by git tag; the
Helm chart is in talaan-dev/helm-charts. Adapters never depend on each other. Optional
crates are Cargo features of the binary (compile time) and `[modules]` switches in the
config (run time).

## Standards

| Area | Standard |
|---|---|
| LDAP | RFC 4510–4519 (IETF) |
| Provisioning | SCIM 2.0, RFC 7643/7644 |
| Metrics | OpenMetrics / Prometheus exposition (CNCF) |
| Traces, logs | OpenTelemetry OTLP (CNCF) |
| Webhooks | CloudEvents 1.0 structured JSON (CNCF) |
| Packaging | OCI image (LF), Helm chart (CNCF), systemd unit + FHS paths |
| Supply chain | SPDX SBOM, Sigstore cosign, SLSA provenance, OpenSSF Scorecard |
| Config | 12-factor |

## v0.1 scope (done)

- LDAP: simple bind, search (base/one/sub; and/or/not/equality/presence/substring),
  add, modify, delete, unbind, WhoAmI. LDAPS when a cert is configured.
- SCIM: Users and Groups — create, get, list (`filter=userName eq "x"`), replace, delete.
- Storage: redb; each change appends an event and updates the entry in one transaction.
- Access: root DN writes; bound users read; anonymous only binds. `userPassword`
  is never returned.
- Ops: `/metrics`, `/livez`, `/readyz`, JSON logs, OTLP when
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set, CloudEvents webhooks.
- Deploy: binary + systemd unit, OCI image, Helm chart, GitHub Actions CI.
- CLI: `serve`, `config init|show|enable|disable`, `backup` (offline or `--url`), `restore [--until]`.

## Next

- v0.2: modrdn, StartTLS, schema and ACL rules, SCIM PATCH, search indexes, log snapshots,
  bind rate limiting, `talaan login`.
- v0.3: Raft replication (`talaan cluster ...`), read-only replicas, subtree federation, operator.
- Separate binaries that use the API: web UI, MCP server.

## Not in v0.1

StartTLS, SASL, full schema/ACL language, Raft replication, operator, OIDC,
indexes (search is a scan), SCIM PATCH.

## Verification

- `cargo test`: unit tests for DN, filters, store, passwords.
- Integration test: start the server, drive it with the `ldap3` client crate
  (bind/add/search/modify/delete) and SCIM over HTTP.
- Manual: `ldapsearch` against the running binary and the container.
