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
            Address::Hostname(hostname) => {
                resolve_bind_hostname(hostname, self.ports(), owner, str::to_socket_addrs)
            }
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

fn resolve_bind_hostname<I: IntoIterator<Item = SocketAddr>>(
    hostname: &str,
    ports: &[u16],
    owner: &crate::socket_util::EgressSockets,
    lookup: impl Fn(&str) -> std::io::Result<I>,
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
        result.extend(lookup(&address)?);
    }
    if result.is_empty() {
        return Err(std::io::Error::other(
            "Hostname lookup failed for all ports",
        ));
    }
    Ok(result)
}

#[cfg(all(
    test,
    any(target_os = "android", target_os = "ios", all(unix, feature = "ffi"))
))]
mod tests {
    use super::*;
    use crate::socket_util::EgressSockets;
    use std::{io, sync::Arc};

    #[test]
    fn protected_bind_accepts_ip_literals_and_rejects_native_hostname_lookup() {
        let protected =
            EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
                panic!("converting a bind address must not open a socket")
            })));
        let lookup = |_: &str| -> io::Result<[SocketAddr; 1]> {
            panic!("protected bind must not call native lookup")
        };
        let error =
            resolve_bind_hostname("listener.test", &[1080], &protected, lookup).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("literal listener"));

        assert_eq!(
            resolve_bind_hostname("[fe80::1%3]", &[1080], &protected, lookup).unwrap(),
            ["[fe80::1%3]:1080".parse::<SocketAddr>().unwrap()]
        );
        let literal =
            NetLocationPortRange::new(Address::Ipv4("127.0.0.1".parse().unwrap()), vec![1080])
                .unwrap();
        assert_eq!(
            literal.to_socket_addrs_for(&protected).unwrap(),
            ["127.0.0.1:1080".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn standalone_bind_can_use_native_hostname_lookup() {
        let address = "127.0.0.1:1080".parse::<SocketAddr>().unwrap();
        let addresses = resolve_bind_hostname(
            "listener.test",
            &[1080],
            &EgressSockets::Standalone,
            |name| {
                assert_eq!(name, "listener.test:1080");
                Ok([address])
            },
        )
        .unwrap();
        assert_eq!(addresses, [address]);
    }
}
