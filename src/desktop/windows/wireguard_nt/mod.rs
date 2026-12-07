//! Borrow an operator-configured WireGuardNT link for the supervised process.

mod abi;
mod journal;
mod loader;
mod scope;
mod session;

pub(crate) use session::Session;
