//! Direct same-family TCP and UDP probes for the isolated native WireGuard lab.

use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use blazecore_test_support::{
    test_servers::{start_tcp_stream_echo_server, start_udp_response_server},
    wireguard::ECHO_TCP_BYTES,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    time,
};

#[cfg(target_os = "linux")]
#[path = "native_probe/attach.rs"]
mod attach;
#[path = "native_probe/measure.rs"]
mod measure;

const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const SERVER_TIMEOUT: Duration = Duration::from_secs(40);
const SUSTAINED_SERVER_TIMEOUT: Duration = Duration::from_secs(60);

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        #[cfg(target_os = "linux")]
        [mode, outer, binary, config] if mode == "attach" => attach::run(
            outer,
            std::path::Path::new(binary),
            std::path::Path::new(config),
        ),
        [mode, source, peer, warmup, samples]
            if matches!(mode.as_str(), "measure-tcp" | "measure-udp") =>
        {
            let source = parse(source)?;
            let peer: SocketAddr = parse(peer)?;
            check_family(source, peer.ip())?;
            measure::run(mode, source, peer, parse(warmup)?, parse(samples)?).await
        }
        [mode, source, peer, warmup] if matches!(mode.as_str(), "sustain-tcp" | "sustain-udp") => {
            let source = parse(source)?;
            let peer: SocketAddr = parse(peer)?;
            check_family(source, peer.ip())?;
            measure::sustain(mode, source, peer, parse(warmup)?).await
        }
        [mode, address, peer] => run_probe(mode, address, peer).await,
        _ => Err(usage()),
    }
}

async fn run_probe(mode: &str, address: &str, peer: &str) -> io::Result<()> {
    let address = parse(address)?;
    if matches!(mode, "serve" | "serve-sustained") {
        let client = parse(peer)?;
        check_family(address, client)?;
        let timeout = if mode == "serve" {
            SERVER_TIMEOUT
        } else {
            SUSTAINED_SERVER_TIMEOUT
        };
        return serve(address, client, timeout).await;
    }

    let peer: SocketAddr = parse(peer)?;
    check_family(address, peer.ip())?;
    let bytes = match mode {
        "tcp" => time::timeout(CLIENT_TIMEOUT, probe_tcp(address, peer)).await??,
        "udp" => time::timeout(CLIENT_TIMEOUT, probe_udp(address, peer)).await??,
        _ => return Err(usage()),
    };
    println!("{bytes}");
    Ok(())
}

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: native_probe serve|serve-sustained <bind IP> <client IP> | tcp|udp <source IP> <peer IP:port> | measure-tcp|measure-udp <source IP> <peer IP:port> <warmup> <samples> | sustain-tcp|sustain-udp <source IP> <peer IP:port> <warmup> | Linux: attach <outer netns> <CLI absolute path> <config absolute path>",
    )
}

fn parse<T: FromStr>(value: &str) -> io::Result<T> {
    value.parse().map_err(|_| usage())
}

fn check_family(local: IpAddr, peer: IpAddr) -> io::Result<()> {
    if local.is_ipv4() != peer.is_ipv4()
        || local.to_canonical() != local
        || peer.to_canonical() != peer
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native probe endpoints must use the same canonical IP family",
        ));
    }
    Ok(())
}

async fn serve(bind: IpAddr, client: IpAddr, timeout: Duration) -> io::Result<()> {
    let bind = bind.to_string();
    let tcp = start_tcp_stream_echo_server(&bind, 0).await?;
    let udp = start_udp_response_server(&bind, 0, move |bytes, remote| {
        if remote.ip() == client {
            bytes.to_vec()
        } else {
            Vec::new()
        }
    })
    .await?;
    println!("{} {}", tcp.local_addr().port(), udp.local_addr().port());
    io::stdout().flush()?;
    time::sleep(timeout).await;
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "native probe server deadline expired",
    ))
}

async fn probe_tcp(source: IpAddr, peer: SocketAddr) -> io::Result<usize> {
    let socket = if source.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(source, 0))?;
    let mut stream = socket.connect(peer).await?;
    if stream.local_addr()?.ip() != source || stream.peer_addr()? != peer {
        return Err(io::Error::other("unexpected TCP probe endpoints"));
    }

    let payload: Vec<_> = (0..ECHO_TCP_BYTES).map(|i| (i ^ (i >> 8)) as u8).collect();
    let (read, mut write) = stream.split();
    let send = async {
        write.write_all(&payload).await?;
        write.shutdown().await
    };
    let receive = async {
        let mut reply = Vec::with_capacity(payload.len() + 1);
        read.take((payload.len() + 1) as u64)
            .read_to_end(&mut reply)
            .await?;
        if reply != payload {
            return Err(io::Error::other("TCP echo payload differs"));
        }
        Ok(())
    };
    tokio::try_join!(send, receive)?;
    Ok(payload.len())
}

async fn probe_udp(source: IpAddr, peer: SocketAddr) -> io::Result<usize> {
    let socket = UdpSocket::bind(SocketAddr::new(source, 0)).await?;
    let mut bytes = 0;
    let mut reply = [0; 1201];
    for data in [
        &b"wireguard"[..],
        &b"second-datagram"[..],
        &[0x5a; 1200][..],
    ] {
        if socket.send_to(data, peer).await? != data.len() {
            return Err(io::Error::other("short UDP probe send"));
        }
        let (length, sender) = socket.recv_from(&mut reply).await?;
        if sender != peer || &reply[..length] != data {
            return Err(io::Error::other("UDP echo source or payload differs"));
        }
        bytes += length;
    }
    Ok(bytes)
}
