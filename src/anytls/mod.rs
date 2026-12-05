//! AnyTLS protocol implementation for blazecore
//!
//! AnyTLS is a TLS-based proxy protocol with:
//! - Session multiplexing: Multiple proxy streams over a single TLS connection
//! - Configurable padding: First N packets are padded to obscure fingerprints
//! - Password authentication: SHA256-based user authentication
//!
//! Portions are derived from anytls-rs (<https://github.com/jxo-me/anytls-rs>)
//! under the MIT License; see `THIRD_PARTY_NOTICES.md`.

mod anytls_client_handler;
mod anytls_client_pool;
mod anytls_client_session;
mod anytls_padding;
mod anytls_server_handler;
mod anytls_server_session;
mod anytls_stream;
mod anytls_types;

#[cfg(test)]
mod pool_tests;

pub use anytls_client_handler::AnyTlsClientHandler;
pub use anytls_client_pool::PoolOptions;
pub use anytls_padding::PaddingFactory;
pub use anytls_server_handler::AnyTlsServerHandler;
pub(crate) use anytls_server_handler::Authentication;

pub(crate) fn password_hash(password: &str) -> [u8; 32] {
    use aws_lc_rs::digest::{SHA256, digest};

    digest(&SHA256, password.as_bytes())
        .as_ref()
        .try_into()
        .expect("SHA256 length")
}
