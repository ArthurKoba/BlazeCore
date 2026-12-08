//! Independent, bounded encrypted peer for the Android VpnService IP probe.
//! It drives awgtun directly, including standard WG, without BlazeCore routing.
use awgtun::{
    amnezia::{Amnezia3Config, HeaderConfig, HeaderRange, PaddingConfig},
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    time::{Duration, Instant},
};

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [provider, directory] = args.as_slice() else {
        return Err(io::Error::other("usage: android_ip_peer wg|awg directory"));
    };
    if !["wg", "awg"].contains(&provider.as_str()) {
        return Err(io::Error::other("invalid provider"));
    }
    let directory = PathBuf::from(directory);
    fs::create_dir_all(&directory)?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(20)))?;
    let guard = UdpSocket::bind("127.0.0.1:0")?;
    guard.set_nonblocking(true)?;
    let secret = StaticSecret::from([41; 32]);
    let public = PublicKey::from(&secret);
    let remote = PublicKey::from(&StaticSecret::from([42; 32]));
    let tunnel = tunnel(provider, secret, remote)?;
    let ready = json!({"provider":provider,"udp_port":socket.local_addr()?.port(),"guard_port":guard.local_addr()?.port(),"server_public":STANDARD.encode(public.as_bytes()),"client_private":STANDARD.encode([42;32]),"psk":STANDARD.encode([43;32])});
    fs::write(directory.join("ready.json"), serde_json::to_vec(&ready)?)?;
    let output = File::create(directory.join("received.jsonl"))?;
    let mut peer = Peer {
        tunnel,
        socket,
        endpoint: None,
        output,
        packets: 0,
        commands: 0,
        directory,
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut guard_buffer = [0; 2048];
    let mut next_tick = Instant::now();
    while Instant::now() < deadline && !peer.directory.join("stop").exists() {
        peer.receive()?;
        peer.commands()?;
        if Instant::now() >= next_tick {
            peer.tick()?;
            next_tick = Instant::now() + Duration::from_millis(250);
        }
        if guard.recv_from(&mut guard_buffer).is_ok() {
            return Err(io::Error::other(
                "unprotected control leaked to physical UDP guard",
            ));
        }
    }
    fs::write(
        peer.directory.join("peer_result.json"),
        serde_json::to_vec(
            &json!({"packets":peer.packets,"commands":peer.commands,"direct_leak":false}),
        )?,
    )?;
    Ok(())
}

fn tunnel(provider: &str, secret: StaticSecret, remote: PublicKey) -> io::Result<Tunn> {
    if provider == "wg" {
        return Ok(Tunn::new(secret, remote, Some([43; 32]), None, 1, None));
    }
    let mut config = Amnezia3Config::default();
    config.headers = HeaderConfig::new(
        HeaderRange::new(101, 101).unwrap(),
        HeaderRange::new(201, 201).unwrap(),
        HeaderRange::new(301, 301).unwrap(),
        HeaderRange::new(401, 401).unwrap(),
    )
    .map_err(io::Error::other)?;
    config.paddings = PaddingConfig::new(12, 12, 12, 12).map_err(io::Error::other)?;
    config.mtu = 1408;
    Tunn::new_with_amnezia3(secret, remote, Some([43; 32]), None, 1, None, config)
        .map_err(io::Error::other)
}

struct Peer {
    tunnel: Tunn,
    socket: UdpSocket,
    endpoint: Option<SocketAddr>,
    output: File,
    packets: usize,
    commands: usize,
    directory: PathBuf,
}
impl Peer {
    fn receive(&mut self) -> io::Result<()> {
        let mut input = [0; 2049];
        let mut output = [0; 4096];
        let (length, address) = match self.socket.recv_from(&mut input) {
            Ok(value) => value,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if length > 2048 {
            return Ok(());
        }
        let result = self
            .tunnel
            .decapsulate(Some(address.ip()), &input[..length], &mut output);
        if !matches!(result, TunnResult::Err(_)) {
            self.endpoint = Some(address);
        }
        self.result(result, address)?;
        self.flush(address, &mut output)
    }
    fn result(&mut self, result: TunnResult<'_>, address: SocketAddr) -> io::Result<()> {
        match result {
            TunnResult::WriteToNetwork(packet) => {
                self.socket.send_to(packet, address)?;
            }
            TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                self.plain(packet)?
            }
            _ => {}
        }
        Ok(())
    }
    fn flush(&mut self, address: SocketAddr, output: &mut [u8]) -> io::Result<()> {
        for _ in 0..16 {
            match self.tunnel.decapsulate(None, &[], output) {
                TunnResult::WriteToNetwork(packet) => {
                    self.socket.send_to(packet, address)?;
                }
                _ => break,
            }
        }
        Ok(())
    }
    fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        let Some(address) = self.endpoint else {
            return Ok(());
        };
        let mut output = [0; 4096];
        let result = self.tunnel.encapsulate(packet, &mut output);
        while let Some(prelude) = self.tunnel.poll_outgoing_packet() {
            self.socket.send_to(&prelude, address)?;
        }
        self.result(result, address)
    }
    fn tick(&mut self) -> io::Result<()> {
        let Some(address) = self.endpoint else {
            return Ok(());
        };
        let mut output = [0; 4096];
        let result = self.tunnel.update_timers(&mut output);
        self.result(result, address)
    }
    fn commands(&mut self) -> io::Result<()> {
        let path = self.directory.join("commands.json");
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if bytes.len() > 65536 {
            return Err(io::Error::other("command budget exceeded"));
        }
        let commands: Vec<Value> = serde_json::from_slice(&bytes)?;
        if commands.len() > 64 {
            return Err(io::Error::other("command count exceeded"));
        }
        if self.endpoint.is_none() {
            return Ok(());
        }
        for command in commands.iter().skip(self.commands) {
            let packet = STANDARD
                .decode(
                    command["packet"]
                        .as_str()
                        .ok_or_else(|| io::Error::other("missing packet"))?,
                )
                .map_err(io::Error::other)?;
            if packet.len() > 1408 {
                return Err(io::Error::other("inner packet too large"));
            }
            self.send(&packet)?;
            self.commands += 1;
        }
        Ok(())
    }
    fn plain(&mut self, packet: &[u8]) -> io::Result<()> {
        if !probe_packet(packet) {
            return Ok(());
        }
        if self.packets >= 256 {
            return Err(io::Error::other("receive budget exceeded"));
        }
        writeln!(self.output, "{}", json!({"packet":STANDARD.encode(packet)}))?;
        self.output.flush()?;
        self.packets += 1;
        if let Some(reply) = udp_reply(packet) {
            self.send(&reply)?;
        }
        Ok(())
    }
}

fn probe_packet(packet: &[u8]) -> bool {
    match packet.first().map(|value| value >> 4) {
        Some(4) => packet
            .get(16..20)
            .is_some_and(|ip| ip == [10, 77, 0, 1] || ip == [10, 0, 2, 2]),
        Some(6) => packet
            .get(24..40)
            .is_some_and(|ip| ip == "fd77::1".parse::<std::net::Ipv6Addr>().unwrap().octets()),
        _ => false,
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
fn udp_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let (header, protocol) = match packet.first()? >> 4 {
        4 => (usize::from(packet[0] & 15) * 4, *packet.get(9)?),
        6 => (40, *packet.get(6)?),
        _ => return None,
    };
    let body = packet.get(header..)?;
    if protocol != 17 || body.len() < 8 || body[2..4] != 7000u16.to_be_bytes() {
        return None;
    }
    let payload = &body[8..];
    if !payload.starts_with(b"android-IP-UDP") {
        return None;
    }
    let mut reply = packet.to_vec();
    reply[header..header + 2].copy_from_slice(&body[2..4]);
    reply[header + 2..header + 4].copy_from_slice(&body[..2]);
    reply[header + 6..header + 8].fill(0);
    let mut pseudo = Vec::new();
    if header == 40 {
        reply[8..24].copy_from_slice(&packet[24..40]);
        reply[24..40].copy_from_slice(&packet[8..24]);
        reply[7] = 64;
        pseudo.extend_from_slice(&reply[8..40]);
        pseudo.extend_from_slice(&(body.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
    } else {
        reply[12..16].copy_from_slice(&packet[16..20]);
        reply[16..20].copy_from_slice(&packet[12..16]);
        reply[8] = 64;
        reply[10..12].fill(0);
        let value = checksum(&reply[..header]);
        reply[10..12].copy_from_slice(&value.to_be_bytes());
        pseudo.extend_from_slice(&reply[12..20]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    pseudo.extend_from_slice(&reply[header..]);
    let value = checksum(&pseudo);
    reply[header + 6..header + 8]
        .copy_from_slice(&(if value == 0 { 65535 } else { value }).to_be_bytes());
    Some(reply)
}
