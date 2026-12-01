//! talaan#29: on a host without CA certificates, the CLI's HTTP client must not panic. Its own test
//! binary (one process), because it changes the environment for the whole process.
#![cfg(feature = "api")]

#[test]
fn a_host_without_ca_certificates_gets_a_client_for_http_and_an_error_for_https() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    // SAFETY: the only test in this binary; nothing else reads the environment concurrently.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &empty);
        std::env::remove_var("SSL_CERT_DIR");
    }
    // Plain HTTP needs no CA: a client, not a panic.
    assert!(talaan::ops::http_client("http://talaan:8080").is_ok());
    // HTTPS: either a client (the platform found roots elsewhere) or the clear error, never a panic.
    if let Err(e) = talaan::ops::http_client("https://talaan:8080") {
        assert!(e.contains("no CA certificates found"), "{e}");
        assert!(
            e.contains("ca-certificates") && e.contains("SSL_CERT_FILE"),
            "{e}"
        );
    }
}
