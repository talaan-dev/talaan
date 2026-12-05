//! The `talaan` server binary: wires the Talaan crates together according to the
//! Cargo features compiled in and the `[modules]` switched on in the config.

pub mod config;
pub mod ops;
#[cfg(feature = "raft")]
pub mod raft_certs;
pub mod server;
