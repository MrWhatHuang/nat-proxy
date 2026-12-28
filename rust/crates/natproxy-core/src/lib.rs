//! natproxy Rust implementation of the `client` (sender) and `receiver` roles.
//!
//! The Go server is unchanged; both sides speak the same newline-delimited
//! JSON protocol defined in `wire`.

pub mod client;
pub mod device;
pub mod receiver;
pub mod transport;
pub mod wire;
