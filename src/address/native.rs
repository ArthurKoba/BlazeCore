use super::*;
use std::net::ToSocketAddrs;

impl NetLocationPortRange {
    pub fn to_socket_addrs(&self) -> std::io::Result<Vec<SocketAddr>> {
        self.to_socket_addrs_for(&crate::socket_util::EgressSockets::Standalone)
    }

    pub(crate) fn to_socket_addrs_for(
        &self,
        owner: &crate::socket_util::EgressSockets,
    ) -> std::io::Result<Vec<SocketAddr>> {
        match self.address() {
            Address::Hostname(hostname) => resolve_bind_hostname(hostname, self.ports(), owner),
            address => Ok(self
                .ports()
                .iter()
                .map(|&port| {
                    address
                        .socket_addr(port)
                        .expect("literal address has a socket value")
                })
                .collect()),
        }
    }
}

fn resolve_bind_hostname(
    hostname: &str,
    ports: &[u16],
    owner: &crate::socket_util::EgressSockets,
) -> std::io::Result<Vec<SocketAddr>> {
    let mut result = Vec::new();
    for &port in ports {
        let address = format!("{hostname}:{port}");
        if let Ok(socket) = address.parse::<SocketAddr>() {
            result.push(socket);
            continue;
        }
        // Native resolution must never precede the runtime policy guard.
        owner.check_native_hostname()?;
        result.extend(address.to_socket_addrs()?);
    }
    if result.is_empty() {
        return Err(std::io::Error::other(
            "Hostname lookup failed for all ports",
        ));
    }
    Ok(result)
}
