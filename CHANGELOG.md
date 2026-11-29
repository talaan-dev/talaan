# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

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
