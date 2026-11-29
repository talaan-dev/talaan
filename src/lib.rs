//! The `talaan` server binary: wires the Talaan crates together according to the
//! Cargo features compiled in and the `[modules]` switched on in the config.

pub mod config;
pub mod ops;
pub mod server;
