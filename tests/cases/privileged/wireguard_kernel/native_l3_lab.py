"""Real native L3 hub + two city routers + two LANs. No host routing changes."""
import fcntl
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


AWG_PROFILE = dict(version="3.1", s1=12, s2=24, h1=101, h2=201, h3=301, h4=401)


def command(ns, *args, data=None, check=True):
    prefix = [] if ns == 0 else ["nsenter", "-t", str(ns), "-n", "--"]
    try:
        return subprocess.run(prefix + list(args), input=data, capture_output=True, check=check, timeout=30)
    except subprocess.CalledProcessError as error:
        sys.stderr.buffer.write(error.stderr or b"")
        raise


def ip(ns, *args):
    return command(ns, "ip", *map(str, args))


def child_namespace():
    process = subprocess.Popen(["unshare", "--net", "sleep", "180"])
    expected = os.readlink("/proc/self/ns/net")
    for _ in range(100):
        if os.readlink(f"/proc/{process.pid}/ns/net") != expected:
            ip(process.pid, "link", "set", "lo", "up")
            return process
        time.sleep(0.01)
    raise RuntimeError("network namespace creation timed out")


def link(left_ns, left, right_ns, right, v4_left, v4_right, v6_left=None, v6_right=None):
    left_temporary, right_temporary = "bl"+str(right_ns), "br"+str(right_ns)
    ip(0, "link", "add", left_temporary, "type", "veth", "peer", "name", right_temporary)
    for ns, temporary, name, v4, v6 in [(left_ns, left_temporary, left, v4_left, v6_left), (right_ns, right_temporary, right, v4_right, v6_right)]:
        if ns:
            ip(0, "link", "set", temporary, "netns", ns)
        ip(ns, "link", "set", "dev", temporary, "name", name)
        ip(ns, "link", "set", name, "up")
        if v4:
            ip(ns, "address", "add", v4, "dev", name)
        if v6:
            ip(ns, "-6", "address", "add", v6, "dev", name, "nodad")


def keypair(work, name):
    private = command(0, "wg", "genkey").stdout.strip()
    public = command(0, "wg", "pubkey", data=private+b"\n").stdout.strip().decode()
    path = work / (name+".key")
    path.write_bytes(private+b"\n")
    path.chmod(0o600)
    return private.decode(), public


def native_interface(name, private, role, port, mark, table, addresses, routes, peers, underlay="wan"):
    return dict(role=role, device_name=name, device_alias="native-l3-"+name, backend="require_native", initial_state="up_keyless", private_key=private,
                listen_port=port, mtu=1408, addresses=addresses, routes=routes, underlay_device=underlay,
                underlay_routes=[dict(prefix="192.0.2.0/24")], underlay_mark=mark, underlay_table=table, peers=peers)


def prefix_route(ns, family, table, prefix, device, gateway=None):
    args = [family, "route", "add", prefix, "dev", device, "table", str(table), "metric", "100"]
    if gateway:
        args += ["via", gateway]
    ip(ns, *args)


def prepare(ns, work, name, interfaces, local_routes):
    command(ns,"sysctl","-qw","net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0","net.ipv4.conf.wan.rp_filter=0")
    for family in ["-4", "-6"]:
        ip(ns, family, "rule", "add", "pref", "100", "table", "local")
        ip(ns, family, "rule", "del", "pref", "0", "table", "local")
        ip(ns, family, "rule", "add", "pref", "200", "table", "176")
        ip(ns, family, "route", "add", "unreachable", "default", "table", "176", "metric", "32760")
        command(ns, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    for number, interface in enumerate(interfaces):
        device = interface["device_name"]
        if command(ns,"ip","link","show",device,check=False).returncode!=0:
            ip(ns,"link","add",device,"type","wireguard")
        ip(ns, "link", "set", device, "alias", interface["device_alias"], "mtu", "1408", "addrgenmode", "none")
        if interface["initial_state"]!="down_empty":
            command(ns,"wg","set",device,"listen-port",str(interface["listen_port"]),"fwmark",str(interface["underlay_mark"]))
            ip(ns,"link","set",device,"up")
        command(ns, "sysctl", "-qw", "net.ipv4.conf."+device+".forwarding=1", "net.ipv6.conf."+device+".forwarding=1")
        for address in interface["addresses"]:
            family = "-6" if ":" in address else "-4"
            args = [family, "address", "add", address, "dev", device]
            if family == "-6":
                args += ["nodad", "noprefixroute"]
            ip(ns, *args)
        for family in ["-4", "-6"]:
            ip(ns, family, "rule", "add", "pref", str(1+number), "fwmark", str(interface["underlay_mark"])+"/0xffffffff", "table", str(interface["underlay_table"]))
            ip(ns, family, "route", "add", "unreachable", "default", "table", str(interface["underlay_table"]), "metric", "32760")
        for underlay in interface["underlay_routes"]:
            prefix_route(ns, "-6" if ":" in underlay["prefix"] else "-4", interface["underlay_table"], underlay["prefix"], interface["underlay_device"], underlay.get("gateway"))
        for prefix in interface["routes"]:
            prefix_route(ns, "-6" if ":" in prefix else "-4", 176, prefix, device)
    for route in local_routes:
        prefix_route(ns, "-6" if ":" in route["prefix"] else "-4", 176, route["prefix"],
                     route["device_name"], route.get("gateway"))
    config = work / (name+".json")
    config.write_text(json.dumps([dict(global_settings=dict(linux_wireguard=dict(protected_table=176, local_routes=local_routes, local_sources=[dict(device_name="lan",prefixes=[r["prefix"] for r in local_routes if r["device_name"]=="lan"])] if any(r["device_name"]=="lan" for r in local_routes) else [], interfaces=interfaces)))]))
    return config


def start(ns, binary, config, work, name, tun_fd=None):
    command(ns, binary, "check", str(config))
    log = open(work/(name+".log"), "w+")
    prefix = [] if ns == 0 else ["nsenter", "-t", str(ns), "-n", "--"]
    inherited = [] if tun_fd is None else ["--inherit-tun-fd", str(tun_fd)]
    process = subprocess.Popen(
        prefix + [binary, "-t", "1", "--no-reload", *inherited, str(config)],
        pass_fds=() if tun_fd is None else (tun_fd,), stdout=log, stderr=log,
    )
    for _ in range(160):
        log.flush()
        if "Servers ready" in Path(log.name).read_text():
            return process, log
        if process.poll() is not None:
            # Runtime diagnostics contain no config keys. Do not print generated configs.
            raise RuntimeError(name+" exited: "+Path(log.name).read_text()[-4000:])
        time.sleep(0.05)
    raise RuntimeError(name+" did not become ready")


def stop(process):
    if process.poll() is None:
        process.terminate()
    result = process.wait(timeout=12)
    if result != 0:
        raise RuntimeError(f"native process exited {result}")


def helper():
    mode, address, target = sys.argv[2:5]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    if mode == "capture":
        sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));sock.bind((address,0));sock.settimeout(.1)
        until=time.monotonic()+float(target);leaks=0;packets=0
        print("READY",flush=True)
        while time.monotonic()<until:
            try:packet=sock.recv(65535)
            except TimeoutError:continue
            packets+=1
            if b"native-L3-leak-marker" in packet or b"native-L3-spoof-marker" in packet:leaks+=1
        print(json.dumps(dict(leaks=leaks,packets=packets)),flush=True)
    elif mode == "receive":
        sock=socket.socket(family,socket.SOCK_RAW,253);sock.bind((address,0));sock.settimeout(.1)
        until=time.monotonic()+float(target);leaks=0
        print("READY",flush=True)
        while time.monotonic()<until:
            try:packet=sock.recv(65535)
            except TimeoutError:continue
            if b"native-L3-leak-marker" in packet:leaks+=1
        print(json.dumps(dict(leaks=leaks)),flush=True)
    elif mode == "leak":
        sock=socket.socket(family,socket.SOCK_RAW,253);sock.bind((address,0))
        for _ in range(50):
            try:sock.sendto(b"native-L3-leak-marker"+bytes(80),(target,0))
            except OSError:pass
            time.sleep(.01)
    elif mode == "spoof":
        body=b"native-L3-spoof-marker"+bytes(80)
        header=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(body),0,0,64,253,0,socket.inet_aton(address),socket.inet_aton(target))
        sock=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1);sock.sendto(header+body,(target,0))
    elif mode == "serve":
        def echo(kind, port):
            protocol = 253 if kind == socket.SOCK_RAW else 0
            sock = socket.socket(family, kind, protocol)
            if family == socket.AF_INET6 and kind != socket.SOCK_RAW:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            while True:
                if kind == socket.SOCK_STREAM:
                    client, peer = sock.accept()
                    payload = client.recv(4096)
                    assert peer[0] == target, (peer, target)
                    client.sendall(payload)
                    client.close()
                else:
                    payload, peer = sock.recvfrom(65535)
                    assert peer[0] == target, (peer, target)
                    if kind == socket.SOCK_RAW and family == socket.AF_INET:
                        payload = payload[(payload[0]&15)*4:]
                    if kind == socket.SOCK_RAW:
                        if not payload.startswith(b"RAWREQ"):
                            continue
                        payload = b"RAWRSP" + payload[6:]
                    sock.sendto(payload, peer)
        for kind, port in [(socket.SOCK_STREAM, 23451), (socket.SOCK_DGRAM, 23452), (socket.SOCK_RAW, 0)]:
            threading.Thread(target=echo, args=(kind, port), daemon=True).start()
        print("READY", flush=True)
        time.sleep(140)
    elif mode == "probe":
        for kind, port in [(socket.SOCK_STREAM,23451),(socket.SOCK_DGRAM,23452),(socket.SOCK_RAW,0)]:
            sock=socket.socket(family,kind,253 if kind==socket.SOCK_RAW else 0)
            sock.settimeout(4)
            sock.bind((address,0))
            payload=b"native-L3-preserved-IP-and-protocol-253"+os.urandom(64)
            if kind==socket.SOCK_RAW:payload=b"RAWREQ"+payload
            if kind==socket.SOCK_STREAM:
                sock.connect((target,port));sock.sendall(payload);result=sock.recv(4096)
            else:
                sock.sendto(payload,(target,port));result=sock.recv(65535)
                if kind==socket.SOCK_RAW and family==socket.AF_INET:
                    result=result[(result[0]&15)*4:]
            expected=b"RAWRSP"+payload[6:] if kind==socket.SOCK_RAW else payload
            assert result==expected, (kind, result)
            sock.close()
        print("TCP UDP raw253 preserved", address, target)
    else:
        raise RuntimeError("invalid helper mode")


def capture(ns, device, work, name, seconds=1.5):
    path=work/(name+".capture");log=open(path,"w+")
    process=subprocess.Popen(["nsenter","-t",str(ns),"-n","--","python3",__file__,"helper","capture",device,str(seconds)],stdout=log,stderr=log)
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if "READY" in path.read_text():
            return process, log
        if process.poll() is not None:
            log.close()
            raise RuntimeError("packet capture failed: " + path.read_text())
        time.sleep(.02)
    process.terminate()
    log.close()
    raise RuntimeError("packet capture did not start: " + path.read_text())

def transferred(ns, device, column):
    return sum(int(row.split()[column]) for row in command(ns,"wg","show",device,"transfer").stdout.splitlines())


def captured(result):
    process,log=result
    assert process.wait(timeout=5)==0
    rows=Path(log.name).read_text().splitlines();log.close()
    return json.loads(rows[-1])


def preflight(binary,shape):
    work=Path(tempfile.mkdtemp(prefix="native-preflight-",dir="/run"));private,_=keypair(work,"local");_,public=keypair(work,"remote")
    ip(0,"link","set","lo","up");ip(0,"link","add","wan","type","bridge");ip(0,"link","set","wan","up");ip(0,"addr","add","192.0.2.1/24","dev","wan")
    interface=native_interface("native0",private,"client",51820,16994,177,["10.88.0.1/32"],["198.51.100.0/24"],[dict(public_key=public,endpoint="192.0.2.2:51820",allowed_ips=["198.51.100.0/24"])])
    child=None;foreign=None;extra=None
    try:
        if shape in ("origin","ambiguous"):
            child=child_namespace();link(0,"port",child.pid,"wan",None,"192.0.2.2/24");ip(0,"link","set","port","master","wan")
            prepare(child.pid,work,"origin-child",[interface],[])
            ip(child.pid,"link","set","native0","netns",os.getpid())
            ip(0,"addr","flush","dev","native0")
        config=prepare(0,work,"preflight",[interface],[])
        if shape=="conflict":
            ip(0,"link","set","native0","down");command(0,"wg","set","native0","listen-port","0","fwmark","0")
            interface["initial_state"]="down_empty"
            config.write_text(json.dumps([dict(global_settings=dict(linux_wireguard=dict(protected_table=176,interfaces=[interface])))]))
            foreign=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);foreign.bind(("127.0.0.1",51820))
        if shape=="ambiguous":
            foreign=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);foreign.bind(("0.0.0.0",51820))
            extra=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM);extra.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1);extra.bind(("::",51820))
            before=(os.fstat(foreign.fileno()).st_ino,os.fstat(extra.fileno()).st_ino)
        result=command(0,binary,"-t","1","--no-reload",str(config),check=False)
        assert result.returncode==1,result.stderr.decode()[-2000:]
        diagnostic=result.stderr.decode()+result.stdout.decode()
        assert "UDP" in diagnostic and ("network namespace" in diagnostic or "foreign" in diagnostic),diagnostic[-2000:]
        assert command(0,"wg","show","native0","public-key").stdout.strip()==b"(none)"
        assert not list(Path("/run/blazecore").glob("*-wireguard.json"))
        if shape=="conflict":assert foreign.getsockname()==("127.0.0.1",51820)
        if shape=="ambiguous":
            assert before==(os.fstat(foreign.fileno()).st_ino,os.fstat(extra.fileno()).st_ino)
            assert command(0,"wg","show","native0","listen-port").stdout.strip()==b"51820"
        print("native",shape,"rejected before identity acquisition; foreign/original-namespace state preserved")
    finally:
        if foreign:foreign.close()
        if extra:extra.close()
        if child:child.terminate()


def partial_start(binary,shape):
    work=Path(tempfile.mkdtemp(prefix="native-partial-",dir="/run"));ip(0,"link","set","lo","up");ip(0,"link","add","wan","type","bridge");ip(0,"link","set","wan","up");ip(0,"addr","add","192.0.2.1/24","dev","wan")
    interfaces=[]
    for number in range(16):
        private,_=keypair(work,f"local{number}");_,public=keypair(work,f"remote{number}");prefix=f"198.18.{number}.0/24"
        interface=native_interface(f"ng{number:02}",private,"client",51820+number,16994+number,177+number,[f"10.88.{number}.1/32"],[prefix],[dict(public_key=public,endpoint="192.0.2.2:51999",allowed_ips=[prefix])])
        interface["initial_state"]="down_empty";interfaces.append(interface)
    config=prepare(0,work,"partial",interfaces,[])
    _,foreign_public=keypair(work,"foreign");ready=threading.Event();fault=[];errors=[]
    monitor=subprocess.Popen(["stdbuf","-oL","nft","-j","monitor","new","tables"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    def interfere():
        try:
            for line in monitor.stdout:
                if "blazecore_native_" not in line:continue
                if shape=="rollback":
                    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind(("0.0.0.0",51835));fault.append(sock)
                else:
                    command(0,"wg","set","ng15","peer",foreign_public,"allowed-ips","198.19.0.0/24")
                ready.set();return
        except BaseException as error:errors.append(str(error));ready.set()
    threading.Thread(target=interfere,daemon=True).start();time.sleep(.1)
    try:
        result=command(0,binary,"-t","1","--no-reload",str(config),check=False)
        diagnostic=(result.stdout+result.stderr).decode()
        assert ready.wait(2) and not errors,("fault not delivered",errors)
        assert result.returncode==1,diagnostic[-3000:]
        assert "Native Linux WireGuard selected" in diagnostic,"failure happened before any interface activation"
        assert "Servers ready" not in diagnostic,"partial generation signaled readiness"
        for interface in interfaces:
            name=interface["device_name"];assert command(0,"wg","show",name,"public-key").stdout.strip()==b"(none)"
            peers=command(0,"wg","show",name,"peers").stdout.strip()
            assert peers==(foreign_public.encode() if shape=="foreign" and name=="ng15" else b""),name
            row=json.loads(command(0,"ip","-j","link","show",name).stdout)[0];assert "UP" not in row["flags"],name
        if shape=="foreign":
            assert list(Path("/run/blazecore").glob("*-wireguard.json")),"foreign preset drift lost recovery authority"
            assert any(e.get("table",{}).get("name","").endswith("_fence") for e in json.loads(command(0,"nft","-j","list","tables").stdout)["nftables"])
            command(0,"wg","set","ng15","peer",foreign_public,"remove")
            recovered,recovered_log=start(0,binary,config,work,"partial-recovered");stop(recovered)
        assert not list(Path("/run/blazecore").glob("*-wireguard.json"))
        assert not any(e.get("table",{}).get("name","").startswith("blazecore_native_") for e in json.loads(command(0,"nft","-j","list","tables").stdout)["nftables"])
        if fault:assert fault[0].getsockname()==("0.0.0.0",51835)
        print("native partial-start",shape,"PASS: activated subset rolled back, foreign state preserved, no readiness/guard/journal residue")
    finally:
        monitor.terminate();monitor.wait(timeout=3)
        for sock in fault:sock.close()


def foreign_active(binary, io_fault=False):
    work=Path(tempfile.mkdtemp(prefix="native-foreign-active-",dir="/run"));city=child_namespace();core=None;receiver=None
    try:
        ip(0,"link","set","lo","up");ip(0,"link","add","wan","type","bridge");ip(0,"link","set","wan","up");ip(0,"addr","add","192.0.2.1/24","dev","wan")
        link(0,"port",city.pid,"wan",None,"192.0.2.2/24");ip(0,"link","set","port","master","wan")
        private,public=keypair(work,"hub");_,original=keypair(work,"original");attacker,foreign=keypair(work,"attacker")
        interface=native_interface("native0",private,"server",51820,16994,177,["10.88.0.1/32"],["10.1.0.0/24"],[dict(public_key=original,allowed_ips=["10.1.0.0/24"])])
        config=prepare(0,work,"hub",[interface],[]);core,log=start(0,binary,config,work,"hub")
        ip(city.pid,"link","add","attack0","type","wireguard");ip(city.pid,"addr","add","10.1.0.2/32","dev","attack0")
        command(city.pid,"wg","set","attack0","private-key",str(work/"attacker.key"),"peer",public,"allowed-ips","10.88.0.1/32","endpoint","192.0.2.1:51820","persistent-keepalive","1")
        ip(city.pid,"link","set","attack0","up");ip(city.pid,"route","add","10.88.0.1/32","dev","attack0")
        if io_fault:
            command(0,"mount","--bind","/run/blazecore","/run/blazecore")
            command(0,"mount","-o","remount,bind,ro","/run/blazecore")
        command(0,"wg","set","native0","peer",foreign,"allowed-ips","10.1.0.0/24")
        assert core.wait(timeout=8)==1,"foreign active peer did not stop the native generation"
        assert command(0,"wg","show","native0","public-key").stdout.strip()==public.encode()
        assert foreign.encode() in command(0,"wg","show","native0","peers").stdout
        assert list(Path("/run/blazecore").glob("*-wireguard.json"))
        tables=json.loads(command(0,"nft","-j","list","tables").stdout)["nftables"]
        assert any(e.get("table",{}).get("name","").endswith("_fence") for e in tables)
        output=work/"receive.log";stream=open(output,"w+")
        receiver=subprocess.Popen(["python3",__file__,"helper","receive","10.88.0.1","2"],stdout=stream,stderr=stream)
        for _ in range(100):
            if "READY" in output.read_text():break
            time.sleep(.01)
        else:raise RuntimeError("local receiver did not start")
        before=transferred(0,"native0",1)
        command(city.pid,"python3",__file__,"helper","leak","10.1.0.2","10.88.0.1")
        assert receiver.wait(timeout=4)==0,output.read_text()
        assert json.loads(output.read_text().splitlines()[-1])["leaks"]==0,"foreign same-prefix payload continued after failure"
        assert transferred(0,"native0",1)>=before+128,"foreign payload never entered real WG crypto"
        if io_fault:command(0,"mount","-o","remount,bind,rw","/run/blazecore")
        command(0,"wg","set","native0","peer",foreign,"remove","peer",original,"allowed-ips","10.1.0.0/24")
        core,log=start(0,binary,config,work,"hub-recovered");stop(core)
        assert not list(Path("/run/blazecore").glob("*-wireguard.json"))
        assert not any(e.get("table",{}).get("name","").startswith("blazecore_native_") for e in json.loads(command(0,"nft","-j","list","tables").stdout)["nftables"])
        print("native", "fence-io" if io_fault else "foreign-active", "PASS: same-prefix foreign crypto identity preserved, payload fenced, exact recovery cleaned owned generation")
    finally:
        if core and core.poll() is None:core.terminate()
        if receiver and receiver.poll() is None:receiver.terminate()
        city.terminate()


def open_bridge_tun(device):
    tun_fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    try:
        # TUNSETIFF: IFF_TUN | IFF_NO_PI, no virtio header or multiqueue.
        fcntl.ioctl(tun_fd, 0x400454CA, struct.pack("16sH22x", device.encode(), 0x1001))
        fcntl.ioctl(tun_fd, 0x400454CB, 1)  # TUNSETPERSIST: keep routes until namespace teardown.
        ip(0, "link", "set", device, "mtu", "1408", "addrgenmode", "none", "up")
        command(0, "sysctl", "-qw", f"net.ipv4.conf.{device}.rp_filter=0",
                f"net.ipv4.conf.{device}.forwarding=1", f"net.ipv6.conf.{device}.forwarding=1")
    except BaseException:
        os.close(tun_fd)
        raise
    return tun_fd


def start_mixed_hub(binary, work, native, native_site, userspace_site, private, city_public, shape):
    device = "wg-packet"
    tun_fd = open_bridge_tun(device)
    try:
        portable_prefixes = ["0.0.0.0/0", "::/0"] if shape.endswith("-default") else userspace_site
        routes = [dict(prefix=prefix, device_name=device) for prefix in portable_prefixes]
        routes.append(dict(prefix="192.0.2.3/32", device_name="wan", output_only=True))
        config = prepare(0, work, "hub", native, routes)
        nodes = json.loads(config.read_text())
        linux = nodes[0]["global_settings"]["linux_wireguard"]
        linux["packet_bridge"] = dict(device_name=device, mtu=1408)
        linux["local_sources"] = [dict(device_name=device, prefixes=portable_prefixes)]
        allow_fib = [dict(masks=["0.0.0.0/0", "::/0"], action="allow")]
        nodes += [
            dict(stack="raw_ip", device_name=device, mtu=1408,
                 source_prefixes=native_site, rules=allow_fib),
            dict(address="192.0.2.1:51821", rules=allow_fib,
                 protocol=dict(type="wireguard", traffic="raw_ip", backend="require_userspace",
                               wireguard_name="hub-userspace", private_key=private, mtu=1408,
                               addresses=["10.89.0.1/32", "fd89::1/128"],
                               peers=[dict(public_key=city_public, allowed_ips=portable_prefixes)])),
        ]
        if shape.startswith("bridge-awg"):
            nodes[-1]["protocol"]["amnezia"] = AWG_PROFILE
            # The persistent hub bridge remains available for the core to open by name.
            os.close(tun_fd)
            tun_fd = None
        else:
            nodes[-2]["device_fd"] = tun_fd
        config.write_text(json.dumps(nodes))
        return start(0, binary, config, work, "hub", tun_fd)
    finally:
        if tun_fd is not None:
            os.close(tun_fd)


def start_awg_city(ns, binary, work, private, hub_public, site):
    with open("/proc/thread-self/ns/net", "rb") as current, open(f"/proc/{ns}/ns/net", "rb") as city:
        os.setns(city.fileno(), 0)
        try:
            tun_fd = open_bridge_tun("city-awg")
        finally:
            os.setns(current.fileno(), 0)
    try:
        command(ns, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
        for family in ("-4", "-6"):
            ip(ns, family, "route", "add", "default", "dev", "city-awg")
        protocol = dict(type="wireguard", traffic="raw_ip", backend="require_userspace",
                        private_key=private, public_key=hub_public,
                        addresses=["10.88.0.3/32", "fd88::3/128"],
                        allowed_ips=["0.0.0.0/0", "::/0"], persistent_keepalive=1,
                        mtu=1408, amnezia=AWG_PROFILE)
        rule = dict(masks=["0.0.0.0/0", "::/0"], action="allow",
                    client_chain=dict(address="192.0.2.1:51821", protocol=protocol))
        config = work / "city2.json"
        config.write_text(json.dumps([
            dict(stack="raw_ip", device_name="city-awg", device_fd=tun_fd,
                 mtu=1408, source_prefixes=site, rules=[rule])
        ]))
        return start(ns, binary, config, work, "city2", tun_fd)
    finally:
        os.close(tun_fd)


def add_default_bridge_hosts(host):
    routes = [
        dict(family="-4", prefix="198.51.100.2/32", address="198.51.100.2",
             gateway="10.2.0.2", source="10.1.0.2", device_name="lan"),
        dict(family="-6", prefix="2001:db8:102::2/128", address="2001:db8:102::2",
             gateway="fd12::2", source="fd11::2", device_name="lan"),
    ]
    for route in routes:
        args = [route["family"], "address", "add", route["prefix"], "dev", "host"]
        if route["family"] == "-6":
            args.append("nodad")
        ip(host, *args)
    return routes


def run():
    binary, shape, parent = sys.argv[1:4]
    mixed = shape.startswith("bridge")
    bridge_default = shape.endswith("-default")
    assert os.getpid()==1 and os.readlink("/proc/self/ns/net")!=parent
    assert len(json.loads(command(0,"ip","-j","link").stdout))==1
    if shape in ("origin","conflict","ambiguous"):
        preflight(binary,shape)
        return
    if shape in ("rollback","foreign"):
        partial_start(binary,shape)
        return
    if shape in ("foreign-active","fence-io"):
        foreign_active(binary,shape=="fence-io")
        return
    work=Path(tempfile.mkdtemp(prefix="native-l3-",dir="/run"))
    namespaces=[];cores=[];services=[]
    try:
        for _ in range(4):namespaces.append(child_namespace())
        c1,c2,l1,l2=[p.pid for p in namespaces]
        ip(0,"link","set","lo","up")
        ip(0,"link","add","wan","type","bridge")
        ip(0,"link","set","wan","up")
        ip(0,"address","add","192.0.2.1/24","dev","wan")
        for number,city in [(1,c1),(2,c2)]:
            link(0,"port"+str(number),city,"wan",None,f"192.0.2.{number+1}/24")
            ip(0,"link","set","port"+str(number),"master","wan")
        link(c1,"lan",l1,"host","10.1.0.1/24","10.1.0.2/24","fd11::1/64","fd11::2/64")
        link(c2,"lan",l2,"host","10.2.0.1/24","10.2.0.2/24","fd12::1/64","fd12::2/64")
        for ns,v4,v6 in [(l1,"10.1.0.1","fd11::1"),(l2,"10.2.0.1","fd12::1")]:
            ip(ns,"route","add","default","via",v4)
            ip(ns,"-6","route","add","default","via",v6)
        outer_v6=shape=="peers-v6"
        if outer_v6:
            ip(0,"-6","addr","add","2001:db8:40::1/64","dev","wan","nodad")
            hub_mac=json.loads(command(0,"ip","-j","link","show","wan").stdout)[0]["address"]
            for number,city in [(1,c1),(2,c2)]:
                address=f"2001:db8:40::{number+1}"
                ip(city,"-6","addr","add",address+"/64","dev","wan","nodad")
                mac=json.loads(command(city,"ip","-j","link","show","wan").stdout)[0]["address"]
                ip(0,"-6","neigh","replace",address,"lladdr",mac,"dev","wan","nud","permanent")
                ip(city,"-6","neigh","replace","2001:db8:40::1","lladdr",hub_mac,"dev","wan","nud","permanent")
        hk,hp=keypair(work,"hub");h2k,h2p=keypair(work,"hub2");a,ap=keypair(work,"city1");b,bp=keypair(work,"city2")
        sites=[["10.1.0.0/24","fd11::/64","10.88.0.2/32","fd88::2/128"],["10.2.0.0/24","fd12::/64","10.88.0.3/32","fd88::3/128"]]
        peers=[dict(public_key=public,allowed_ips=site) for public,site in [(ap,sites[0]),(bp,sites[1])]]
        if shape in ("peers","peers-v6"):
            hub=[native_interface("hub0",hk,"server",51820,16994,177,["10.88.0.1/32","fd88::1/128"],sites[0]+sites[1],peers)]
        else:
            hub=[native_interface("hub0",hk,"server",51820,16994,177,["10.88.0.1/32","fd88::1/128"],sites[0],[peers[0]])]
            if not mixed:
                hub.append(native_interface("hub1",h2k,"server",51821,16995,178,["10.89.0.1/32","fd89::1/128"],sites[1],[peers[1]]))
        if outer_v6:
            for interface in hub:interface["underlay_routes"]=[dict(prefix="2001:db8:40::/64")]
        if mixed:
            cores.append(start_mixed_hub(binary, work, hub, sites[0], sites[1], h2k, bp, shape))
        else:
            config=prepare(0,work,"hub",hub,[])
            cores.append(start(0,binary,config,work,"hub"))
        exit_hosts = add_default_bridge_hosts(l2) if bridge_default else []
        for number,ns,private,public,port in [(1,c1,a,hp,51820),(2,c2,b,hp if shape in ("peers","peers-v6") else h2p,51820 if shape in ("peers","peers-v6") else 51821)]:
            exit_routes = exit_hosts if number == 2 else []
            if shape.startswith("bridge-awg") and number == 2:
                for route in exit_routes:
                    ip(ns, route["family"], "route", "add", route["prefix"], "via",
                       route["gateway"], "dev", "lan")
                prefixes = sites[1] + [route["prefix"] for route in exit_routes]
                cores.append(start_awg_city(ns, binary, work, private, public, prefixes))
                continue
            endpoint=f"[2001:db8:40::1]:{port}" if outer_v6 else f"192.0.2.1:{port}"
            peer=dict(public_key=public,endpoint=endpoint,allowed_ips=["0.0.0.0/0","::/0"],persistent_keepalive=1)
            interface=native_interface("city",private,"client",51830,16996,177,[f"10.88.0.{number+1}/32",f"fd88::{number+1}/128"],["0.0.0.0/0","::/0"],[peer])
            if outer_v6:interface["underlay_routes"]=[dict(prefix="2001:db8:40::/64")]
            local=[dict(prefix=f"10.{number}.0.0/24",device_name="lan"),dict(prefix="fd11::/64" if number==1 else "fd12::/64",device_name="lan")]
            local.extend({key: route[key] for key in ("prefix", "device_name", "gateway")}
                         for route in exit_routes)
            config=prepare(ns,work,f"city{number}",[interface],local)
            if mixed or os.environ.get("BLAZECORE_NATIVE_L3_FOCUSED") == "1":
                command(ns,"wg","set","city","private-key",str(work/f"city{number}.key"),
                        "peer",public,"allowed-ips","0.0.0.0/0,::/0","endpoint",endpoint,
                        "persistent-keepalive","1")
            else:
                cores.append(start(ns,binary,config,work,f"city{number}"))
        site_exchanges = [(l1, "10.1.0.2", "10.2.0.2"), (l2, "10.2.0.2", "10.1.0.2"),
                          (l1, "fd11::2", "fd12::2"), (l2, "fd12::2", "fd11::2")]
        exit_exchanges = [(l1, route["source"], route["address"]) for route in exit_hosts]
        service_addresses = site_exchanges + [(l2, target, source) for _, source, target in exit_exchanges]
        for ns,address,target in service_addresses:
            log=open(work/(address.replace(":","_")+".service"),"w+")
            process=subprocess.Popen(["nsenter","-t",str(ns),"-n","--","python3",__file__,"helper","serve",address,target],stdout=log,stderr=log)
            services.append((process,log))
        time.sleep(.5)
        for ns,address,target in site_exchanges + exit_exchanges:
            print(command(ns,"python3",__file__,"helper","probe",address,target).stdout.decode().strip())
            command(ns,"ping","-6" if ":" in address else "-4","-n","-c","2","-W","2",target)
        # A forged city-2 source encrypted by city 1 must not reach city-2 LAN.
        observed=capture(l2,"host",work,"spoof")
        before=transferred(c1,"city",2)
        command(c1,"python3",__file__,"helper","spoof","10.2.0.99","10.2.0.2")
        assert captured(observed)["leaks"]==0
        after=transferred(c1,"city",2)
        assert after>=before+128,"spoof test did not send actual encrypted traffic"
        print("cross-peer forged source rejected")
        if mixed:
            observed = capture(os.getpid(), "wan", work, "output-only-route")
            before = transferred(c1, "city", 2)
            command(l1, "python3", __file__, "helper", "leak", "10.1.0.2", "192.0.2.3")
            assert transferred(c1, "city", 2) >= before + 128, "the native city did not send the test traffic"
            assert captured(observed)["leaks"] == 0, "packet escaped through the local output route"
            print("the portable endpoint route blocked LAN transit")
        for process,log in cores:
            assert process.poll() is None, Path(log.name).read_text()[-2000:]
        if mixed or os.environ.get("BLAZECORE_NATIVE_L3_FOCUSED") == "1":
            for process,log in reversed(cores):stop(process)
            cores=[]
            print(f"native L3 {shape} PASS: two city LANs, dual-stack TCP/UDP/ICMP/raw253 and source authorization")
            return
        # Same-boot crash recovery retains the filter until owned keys are retired.
        process,log=cores[1];process.kill();assert process.wait(timeout=5)==-9
        time.sleep(.15)
        assert list(Path("/run/blazecore").glob("*-wireguard.json"))
        cores[1]=start(c1,binary,work/"city1.json",work,"city1-recovered")
        print("native same-boot crash recovery passed")
        # A real physical more-specific route appears while a full tunnel is live.
        # Capture tests the guard before the 3-second reconciliation cadence can act.
        mac=json.loads(command(c2,"ip","-j","link","show","wan").stdout)[0]["address"]
        ip(c1,"neigh","replace","192.0.2.3","lladdr",mac,"dev","wan","nud","permanent")
        ip(c1,"-6","neigh","replace","fd12::2","lladdr",mac,"dev","wan","nud","permanent")
        for family,failure in [("-4","drift"),("-4","missing"),("-6","drift"),("-6","missing"),("both","down")]:
            label=family+"-"+failure
            observed=capture(c1,"wan",work,"fail-"+label)
            if failure=="drift":
                args=["route","add","10.2.0.0/24","via","192.0.2.3","dev","wan"] if family=="-4" else ["-6","route","add","fd12::/64","dev","wan"]
                ip(c1,*args,"table","176","metric","100")
            elif failure=="missing":ip(c1,family,"route","del","default","dev","city","table","176","metric","100")
            else:ip(c1,"link","set","city","down")
            if family in ("-4","both"):command(l1,"python3",__file__,"helper","leak","10.1.0.2","10.2.0.2")
            if family in ("-6","both"):command(l1,"python3",__file__,"helper","leak","fd11::2","fd12::2")
            assert captured(observed)["leaks"]==0,label+" emitted plaintext on the underlay"
            process,log=cores[1]
            assert process.wait(timeout=8)==1,"native drift was not rejected"
            if failure=="drift":
                args[args.index("add")]="del";ip(c1,*args,"table","176","metric","100")
            elif failure=="missing":prefix_route(c1,family,176,"0.0.0.0/0" if family=="-4" else "::/0","city")
            else:ip(c1,"link","set","city","up")
            cores[1]=start(c1,binary,work/"city1.json",work,"city1-"+label+"-restored")
            print("full-tunnel",label,"blocked plaintext before reconciliation; owned state recovered")
        for process,log in reversed(cores):stop(process)
        cores=[]
        assert not list(Path("/run/blazecore").glob("*-wireguard.json"))
        tables=json.loads(command(0,"nft","-j","list","tables").stdout)["nftables"]
        assert not any(e.get("table",{}).get("name","").startswith("blazecore_native_") for e in tables)
        print("native L3",shape,"PASS: dual-stack bidirectional TCP/UDP/ICMP/raw253, preserved LAN IPs, multi-interface leases and cleanup")
    except Exception:
        for label, ns in [("hub",0),("city1",locals().get("c1")),("city2",locals().get("c2"))]:
            if ns is not None:
                for field in ["public-key","listen-port","fwmark","endpoints","latest-handshakes","transfer"]:
                    result=command(ns,"wg","show","all",field,check=False)
                    print(label,field,result.stdout.decode().strip(),flush=True)
        for process,log in cores:
            print(Path(log.name).read_text()[-2500:],flush=True)
        raise
    finally:
        for process,log in cores:
            if process.poll() is None:process.terminate()
        for process,log in services:process.terminate();log.close()
        for process in namespaces:process.terminate()


if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="helper":helper()
    else:run()
