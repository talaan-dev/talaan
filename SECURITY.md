# Security policy

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/talaan-dev/talaan/security/advisories/new),
not in public issues. Expect a first reply within a week.

## What Talaan does to protect logins

- Passwords are hashed with Argon2id on write and never returned or logged.
- Webhook payloads, the change feed and entry history have password hashes removed.
  Only `talaan backup` (admin only) includes them, and writes the file with mode 0600.
- Token comparison is constant-time. The admin password must be 12 characters or more,
  the API token 32 or more.
- Unknown critical LDAP controls are refused (RFC 4511 §4.1.11).
- The container runs as non-root on a distroless image; the Helm chart adds a read-only
  root filesystem and drops all capabilities. The systemd unit runs as a dynamic user
  in a sandbox.

## Known limits in v0.1

- No rate limiting on binds; put Talaan behind a network policy or firewall.
- Plain LDAP on port 3389 sends passwords in clear text. Use LDAPS (`ldaps_listen`)
  outside a trusted network.
