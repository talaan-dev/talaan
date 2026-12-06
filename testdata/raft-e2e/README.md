# Raft test roots (test only)

`ca.pem` is the test root and `int.pem` the test intermediate. They are committed so that the binary can
recognise them: `cluster.raft_ca_file` refuses either one, because their private keys were once committed to
this repository and must not anchor a cluster. Nothing here is trusted outside the tests.

The integration tests in `tests/raft_certs.rs` build their own PKI at run time in a temporary directory;
no other file is kept here.
