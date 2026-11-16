/// ShadowTLS v3 cases whose blazecore server handshakes with a public site (www.cloudflare.com).
///
/// Cases with local handshake servers, including sing-box interoperability, live in the
/// `integration` target.
///
/// Chains use an HTTP proxy as the outer layer and VLESS as the inner protocol:
/// curl -> HTTP proxy (ShadowTLS client) -> ShadowTLS+VLESS server -> local HTTP server.
use blazecore_test_support as common;

use common::test_fixture::ProxyTestFixture;

const SHADOWTLS_PASSWORD: &str = "test-shadowtls-password-123";

// ShadowTLS Server Tests - blazecore server with remote TLS handshake

/// Test blazecore ShadowTLS server with remote handshake (www.cloudflare.com)
/// Chain: curl -> blazecore HTTP proxy (ShadowTLS client) -> blazecore ShadowTLS+VLESS server -> local HTTP server
/// The TLS handshake is performed against the real www.cloudflare.com server
#[tokio::test]
async fn test_blazecore_shadowtls_remote_server() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_shadowtls_client(SHADOWTLS_PASSWORD, "www.cloudflare.com")
        .with_blazecore_shadowtls_remote_server(SHADOWTLS_PASSWORD, "www.cloudflare.com")
        .with_local_http_server()
        .build()
        .await?;

    fixture.test_local_server("/bytes/1", false).await?;
    Ok(())
}

/// Test blazecore ShadowTLS server with remote handshake - large data (200KB)
#[tokio::test]
async fn test_blazecore_shadowtls_remote_http_200kb() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = ProxyTestFixture::new()
        .with_blazecore_shadowtls_client(SHADOWTLS_PASSWORD, "www.cloudflare.com")
        .with_blazecore_shadowtls_remote_server(SHADOWTLS_PASSWORD, "www.cloudflare.com")
        .with_local_http_server()
        .build()
        .await?;

    let body = fixture.test_local_server("/bytes/204800", false).await?;
    assert_eq!(body.len(), 204800, "Expected exactly 200KB");
    Ok(())
}

// Note: Proxy chaining tests (e.g., SOCKS -> ShadowTLS) are not included because
// the test infrastructure doesn't support multiple blazecore clients in a single config
// (each client generates a `client_group: default` entry, causing conflicts).
// This is a test infrastructure limitation, not a ShadowTLS implementation limitation.
