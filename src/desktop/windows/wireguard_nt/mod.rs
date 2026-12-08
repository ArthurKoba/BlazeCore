//! Borrow an operator-configured WireGuardNT link for the supervised process.

mod abi;
mod journal;
mod lease;
mod loader;
mod scope;
mod session;

pub(crate) use session::Session;

mod engine;
mod identity;
mod pipe;
mod policy;
mod ports;
mod protocol;
mod server;
mod service;
mod state;
mod wfp;
pub(crate) use service::run as run_native_guard_service;
