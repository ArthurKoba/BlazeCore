pub(crate) mod browser;
mod carrier;
pub(crate) mod client;
pub(crate) mod connector;
mod h2_io;
mod h3;
pub(crate) mod quic_congestion;
pub(crate) mod quic_profile;
mod server;
mod stream;
pub(crate) mod wire;

pub(crate) use server::XhttpServer;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lifecycle_tests;
