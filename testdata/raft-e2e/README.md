# Raft certificate test chain (test only)

Keys and certificates for `tests/raft_certs.rs`. Test-only: the root (`ca`) and the intermediate
(`int`) exist only to sign these fixtures. Nothing here is trusted outside the tests.

Cluster id `6f1c2f5e-8d7a-4c3b-9a21-0e5d7b8c9a10`. Generated with OpenSSL (P-256, 100-year validity):

- `m1`: member 1, URI SAN `urn:talaan:<cluster>:member:1`, DNS `localhost`; `m1-chain.pem` adds the intermediate.
- `m2`: member 2 (the member the test revokes); `m2-chain.pem`.
- `nomember`: DNS SAN only, no member URI; `nomember-chain.pem`.
- `direct`: member 3 signed directly by the root, with no pinned intermediate; `direct-chain.pem`.
- `int.pem`: the intermediate; its `sha256/` pin is the one the test config uses.
