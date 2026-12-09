#!/usr/bin/env python3
"""Bounded real Android VpnService/TUN qualification in an existing read-only AVD.

Run only against the emulator this process starts. Captures contain test packets,
not user traffic. The library must be freshly built from the intended snapshot.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).resolve().parent
PACKAGE = "com.blazecore.ipprobe"
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0


def command(args, *, timeout=60, env=None):
    completed = subprocess.run([str(value) for value in args], cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, timeout=timeout, creationflags=NO_WINDOW)
    if completed.returncode:
        raise RuntimeError(f"command failed ({completed.returncode}): {args[0]}\n{completed.stdout[-6000:]}")
    return completed.stdout


def wait_for(predicate, seconds, context, *, interval=0.1):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(interval)
    raise TimeoutError(context)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(version, protocol, body, *, hop=1):
    source, destination = (("10.77.0.1", "10.77.0.2") if version == 4 else ("fd77::1", "fd77::2"))
    src, dst = ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed
    if protocol in (1, 58):
        pseudo = b"" if version == 4 else src + dst + struct.pack("!I3xB", len(body), protocol)
        body = body[:2] + struct.pack("!H", checksum(pseudo + body)) + body[4:]
    if protocol in (6, 17):
        pseudo = src + dst + (struct.pack("!BBH", 0, protocol, len(body)) if version == 4 else struct.pack("!I3xB", len(body), protocol))
        value = checksum(pseudo + body) or 65535
        offset = 16 if protocol == 6 else 6
        body = body[:offset] + struct.pack("!H", value) + body[offset + 2:]
    if version == 4:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0x7341, 0x4000, hop, protocol, 0, src, dst)
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    else:
        header = struct.pack("!IHBB16s16s", 6 << 28, len(body), protocol, hop, src, dst)
    return header + body


def probes():
    values = []
    for version, protocol, marker in [(4, 1, b"actual-TUN-TTL1-v4"), (6, 58, b"actual-TUN-TTL1-v6")]:
        body = struct.pack("!BBHHH", 8 if version == 4 else 128, 0, 0, 0x7654, 1) + marker
        values.append(packet(version, protocol, body))
    values += [packet(4, 253, b"actual-TUN-protocol253-v4"), packet(6, 253, b"actual-TUN-protocol253-v6")]
    syn = struct.pack("!HHIIBBHHH", 41001, 7002, 1000, 0, 0x50, 2, 4096, 0, 0)
    values += [packet(4, 6, syn), packet(6, 6, syn)]
    for version in (4, 6):
        payload = f"reverse-UDP{version}".encode()
        values.append(packet(version, 17, struct.pack("!HHHH", 41000, 7001, 8 + len(payload), 0) + payload))
    return values


def received(path):
    if not path.exists():
        return []
    records = []
    for line in path.read_text().splitlines():
        try:
            records.append(base64.b64decode(json.loads(line)["packet"]))
        except (ValueError, KeyError):
            pass  # The writer may currently be finishing its final JSON line.
    return records


def echo_reply(data, version):
    header = 20 if version == 4 else 40
    if len(data) < header + 8 or data[0] >> 4 != version:
        return False
    kind = 0 if version == 4 else 129
    source, destination = (("10.77.0.2", "10.77.0.1") if version == 4 else ("fd77::2", "fd77::1"))
    addresses = (data[12:16], data[16:20]) if version == 4 else (data[8:24], data[24:40])
    expected = (ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed)
    pseudo = b"" if version == 4 else b"".join(addresses) + struct.pack("!I3xB", len(data) - header, 58)
    return (len(data) > header + 8 and data[0] >> 4 == version and addresses == expected and data[header] == kind
            and checksum(pseudo + data[header:]) == 0
            and data[header + 4:header + 8] == struct.pack("!HH", 0x7654, 1)
            and data[header + 8:] == f"actual-TUN-TTL1-v{version}".encode())


def unsolicited_udp_reply(data, version):
    header = 20 if version == 4 else 40
    protocol = data[9] if version == 4 else data[6]
    return (data[0] >> 4 == version and protocol == 17 and len(data) >= header + 8
            and data[header:header + 4] == struct.pack("!HH", 7001, 41000)
            and data[header + 8:] == f"reverse-UDP{version}".encode())


def tcp_reset(data, version):
    header = 20 if version == 4 else 40
    if len(data) < header + 20 or data[0] >> 4 != version:
        return False
    protocol = data[9] if version == 4 else data[6]
    return (protocol == 6 and data[header:header + 4] == struct.pack("!HH", 7002, 41001)
            and data[header + 13] & 4 and struct.unpack("!I", data[header + 8:header + 12])[0] == 1001)


def interface_removed(device):
    addresses = device.run("shell", "ip", "-o", "address", "show")
    return "10.77.0.2" not in addresses and "fd77::2" not in addresses


def tun_interface(device):
    addresses = device.run("shell", "ip", "-o", "address", "show")
    for line in addresses.splitlines():
        if "10.77.0.2" in line:
            return line.split()[1]
    return None


def config(ready, provider):
    protocol = {"type": "wireguard", "traffic": "raw_ip", "backend": "require_userspace",
                "private_key": ready["client_private"], "public_key": ready["server_public"],
                "pre_shared_key": ready["psk"], "addresses": ["10.77.0.2/32", "fd77::2/128"],
                "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive": 1, "mtu": 1408}
    if provider == "awg":
        protocol["amnezia"] = {"version": "3.1", "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                               "h1": 101, "h2": 201, "h3": 301, "h4": 401}
    yaml = json.dumps([{"stack": "raw_ip", "device_name": "ipprobe", "mtu": 1408,
                        "source_prefixes": ["10.77.0.2/32", "fd77::2/128"],
                        "rules": [{"masks": ["0.0.0.0/0", "::/0"], "action": "allow", "client_chain": {
                            "address": f"10.0.2.2:{ready['udp_port']}", "protocol": protocol}}]}])
    return base64.b64encode(json.dumps({"yaml": yaml, "guard_port": ready["guard_port"]}).encode()).decode()


def build_apk(args, directory):
    tools = args.sdk / "build-tools/35.0.1"
    android = args.sdk / "platforms/android-35/android.jar"
    classes, dex = directory / "classes", directory / "dex"
    classes.mkdir(exist_ok=True); dex.mkdir(exist_ok=True)
    java = args.java / "bin"
    command([java / "javac.exe", "-source", "8", "-target", "8", "-bootclasspath", android,
             "-d", classes, *sorted((SOURCE / "java").rglob("*.java"))])
    jar = directory / "classes.jar"
    with zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(classes.rglob("*.class")):
            archive.write(path, path.relative_to(classes).as_posix())
    command([tools / "d8.bat", "--min-api", "26", "--lib", android, "--output", dex, jar])
    unsigned = directory / "unsigned.apk"
    command([tools / "aapt2.exe", "link", "-I", android, "--manifest", SOURCE / "AndroidManifest.xml",
             "--min-sdk-version", "26", "--target-sdk-version", "35", "-o", unsigned])
    with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as archive:
        archive.write(dex / "classes.dex", "classes.dex")
        archive.write(args.library, "lib/x86_64/libblazecore.so")
    aligned, apk = directory / "aligned.apk", directory / "probe.apk"
    command([tools / "zipalign.exe", "-f", "4", unsigned, aligned])
    key = directory / "test-only.jks"
    if not key.exists():
        command([java / "keytool.exe", "-genkeypair", "-keystore", key, "-storepass", "android", "-keypass", "android",
                 "-alias", "ipprobe", "-keyalg", "RSA", "-keysize", "2048", "-validity", "7", "-dname", "CN=Disposable IP qualification"])
    env = os.environ.copy(); env["JAVA_HOME"] = str(args.java)
    command([tools / "apksigner.bat", "sign", "--ks", key, "--ks-pass", "pass:android", "--out", apk, aligned], env=env)
    command([tools / "apksigner.bat", "verify", apk], env=env)
    return apk


def build_capture(args, directory):
    llvm = args.ndk / "toolchains/llvm/prebuilt/windows-x86_64"
    output = directory / "packet_capture"
    command([llvm / "bin/clang.exe", "--target=x86_64-linux-android26", "--sysroot=" + str(llvm / "sysroot"),
             "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror", SOURCE / "packet_capture.c", "-o", output])
    return output


class Device:
    def __init__(self, args):
        self.adb = args.sdk / "platform-tools/adb.exe"
        self.serial = f"emulator-{args.port}"

    def run(self, *args, timeout=30):
        return command([self.adb, "-s", self.serial, *args], timeout=timeout)

    def logs(self):
        return self.run("logcat", "-d", "-v", "brief", "BlazeCoreIpProbe:I", "blazecore:D", "*:S")

    def wait_for_logs(self, *markers, timeout, context):
        def matched():
            logs = self.logs()
            if "FAILED" in logs or "PROTECT false" in logs:
                raise RuntimeError(logs)
            return logs if all(marker in logs for marker in markers) else None

        return wait_for(matched, timeout, context)

    def activity(self, *extras):
        return self.run("shell", "am", "start", "-W", "-n", PACKAGE + "/.ProbeActivity", *extras)


def scenario(args, device, capture, directory, provider):
    work = directory / provider; work.mkdir(exist_ok=True)
    output = (work / "peer.log").open("w")
    peer = subprocess.Popen([str(args.peer), provider, str(work)], cwd=ROOT, stdout=output, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
    monitor = None
    try:
        ready = wait_for(lambda: json.loads((work / "ready.json").read_text()) if (work / "ready.json").exists() else None, 10, "peer readiness")
        device.run("logcat", "-c")
        encoded = config(ready, provider)
        device.activity("--es", "config", encoded)
        interface = wait_for(lambda: tun_interface(device), 10, "test VPN interface creation")
        trace = work / "tun-capture.txt"
        stream = trace.open("w")
        monitor = subprocess.Popen([str(device.adb), "-s", device.serial, "shell", str(capture), interface],
                                   stdout=stream, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
        wait_for(lambda: "CAPTURE_READY" in trace.read_text(), 5, "independent TUN capture readiness")
        device.wait_for_logs("READY running=true", "android-IP-UDP4-after-network-event_OK",
                             timeout=45, context="JNI/VPN UDP exchange before and after the network event")
        wait_for(lambda: any(b"android-IP-unprotected-control" in data for data in received(work / "received.jsonl")),
                 5, "unprotected control must be captured inside WG, rather than disappear or leak directly")
        expected = probes()
        commands = [{"packet": base64.b64encode(data).decode()} for data in expected]
        (work / "commands.json").write_text(json.dumps(commands))
        wait_for(lambda: all("PACKET " + data.hex() in trace.read_text() for data in expected), 10,
                 "full original TTL1/hop1/protocol253/unsolicited UDP packets must reach actual TUN")
        wait_for(lambda: all(any(echo_reply(data, family) for data in received(work / "received.jsonl")) for family in (4, 6)),
                 10, "Android kernel ICMP replies through actual TUN and encrypted peer")
        wait_for(lambda: all(any(tcp_reset(data, family) for data in received(work / "received.jsonl")) for family in (4, 6)),
                 10, "Android kernel TCP resets must return through actual TUN")
        device.wait_for_logs("reverse-UDP4_OK", "reverse-UDP6_OK", timeout=10,
                             context="Android applications must accept unsolicited UDP over actual TUN")
        wait_for(lambda: all(any(unsolicited_udp_reply(data, family) for data in received(work / "received.jsonl")) for family in (4, 6)),
                 5, "host encrypted peer must receive unsolicited UDP application replies")
        device.activity("--es", "config", encoded)
        device.wait_for_logs("DUPLICATE_START", timeout=10, context="replayed start must retain the active JNI session")
        device.activity("--ez", "stop", "true")
        stopped = device.wait_for_logs("STOPPED running=false", timeout=10, context="JNI stop must finish")
        wait_for(lambda: interface_removed(device), 5, "test VPN interface cleanup")
        (work / "logcat.txt").write_text(stopped)
        (work / "stop").touch(); peer.wait(timeout=10)
        if peer.returncode:
            raise RuntimeError((work / "peer.log").read_text())
        result = json.loads((work / "peer_result.json").read_text())
        result.update({"provider": provider, "actual_tun_packets": len(expected), "ttl1_host_delivery": True,
                       "arbitrary_protocol253": True, "unsolicited_udp4_udp6": True, "kernel_icmp4_icmp6": True,
                       "kernel_tcp4_tcp6": True, "jni_network_event_preserves_ip_delivery": True,
                       "jni_stop_cleanup": True, "protect_successes": stopped.count("PROTECT true")})
        (work / "result.json").write_text(json.dumps(result, indent=2))
        return result
    finally:
        try: (work / "logcat.txt").write_text(device.logs())
        except (RuntimeError, subprocess.TimeoutExpired): pass
        try:
            device.activity("--ez", "stop", "true")
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
        (work / "stop").touch()
        if peer.poll() is None:
            try: peer.wait(timeout=5)
            except subprocess.TimeoutExpired: peer.terminate(); peer.wait(timeout=5)
        if monitor is not None:
            try: monitor.wait(timeout=38)
            except subprocess.TimeoutExpired: monitor.terminate(); monitor.wait(timeout=5)
        output.close()


def android_services_ready(device, emulator):
    if emulator.poll() is not None:
        raise RuntimeError(f"disposable Android emulator exited with status {emulator.returncode}")
    try:
        if device.run("shell", "getprop", "sys.boot_completed", timeout=5).strip() != "1":
            return False
        package = device.run("shell", "cmd", "package", "path", "android", timeout=5)
        user = device.run("shell", "am", "get-current-user", timeout=5)
        settings = device.run("shell", "settings", "get", "global", "device_provisioned", timeout=5)
        return package.startswith("package:") and user.strip().isdigit() and settings.strip() in {"0", "1", "null"}
    except (RuntimeError, subprocess.TimeoutExpired):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--peer", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, default=Path("C:/Development/Android/Sdk"))
    parser.add_argument("--ndk", type=Path, default=Path("C:/Development/Android/Sdk/ndk/27.2.12479018"))
    parser.add_argument("--java", type=Path, default=Path("C:/Program Files/JetBrains/CLion 2025.3.3/jbr"))
    parser.add_argument("--avd", default="Blazer_API_35")
    parser.add_argument("--port", type=int, default=5560)
    args = parser.parse_args()
    args.library = args.library.resolve(); args.peer = args.peer.resolve(); directory = args.out.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    if (directory / "wg").exists() or (directory / "awg").exists():
        raise RuntimeError("use a new qualification artifact directory to preserve previous evidence")
    apk = build_apk(args, directory); capture = build_capture(args, directory)
    device = Device(args)
    inventory = command([device.adb, "devices", "-l"])
    if device.serial in inventory:
        raise RuntimeError("refusing to take over an already running emulator")
    emulator_log = (directory / "emulator.log").open("w")
    emulator = subprocess.Popen([str(args.sdk / "emulator/emulator.exe"), "-avd", args.avd, "-port", str(args.port),
                                 "-read-only", "-no-snapshot-load", "-no-snapshot-save", "-no-window", "-no-audio",
                                 "-no-boot-anim"],
                                stdout=emulator_log, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)
    try:
        wait_for(lambda: android_services_ready(device, emulator), 300,
                 "Android package and activity services readiness", interval=2)
        device.run("root"); device.run("wait-for-device", timeout=30)
        if device.run("shell", "id", "-u").strip() != "0":
            raise RuntimeError("actual TUN capture requires root only inside the disposable emulator")
        device.run("shell", "cmd", "package", "path", "android", timeout=45)
        print("Android package service ready. Installing the test APK from a staged file.", flush=True)
        device.run("install", "--no-streaming", "-r", str(apk), timeout=150)
        device.run("shell", "appops", "set", PACKAGE, "ACTIVATE_VPN", "allow")
        device.run("shell", "pm", "grant", PACKAGE, "android.permission.POST_NOTIFICATIONS")
        remote = "/data/local/tmp/blazecore_ip_capture"
        device.run("push", str(capture), remote); device.run("shell", "chmod", "700", remote)
        results = []
        failures = {}
        for provider in ("wg", "awg"):
            try:
                results.append(scenario(args, device, remote, directory, provider))
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
                failures[provider] = str(error)
                print(f"{provider}: {error}", flush=True)

        provenance = {"source_head": command(["git", "-c", "safe.directory=" + str(ROOT), "rev-parse", "HEAD"]).strip(),
                      "library_sha256": sha256(args.library), "apk_sha256": sha256(apk), "peer_sha256": sha256(args.peer),
                      "android_fingerprint": device.run("shell", "getprop", "ro.build.fingerprint").strip(),
                      "android_abi": device.run("shell", "getprop", "ro.product.cpu.abi").strip(),
                      "runtime": "actual API35 x86_64 read-only AVD; not physical ARM64",
                      "results": results, "failures": failures}
        (directory / "qualification.json").write_text(json.dumps(provenance, indent=2))
        print(json.dumps(provenance, indent=2))
        if failures:
            raise RuntimeError("Android qualification failed: " + ", ".join(failures))
    finally:
        if emulator.poll() is None:
            try: device.run("uninstall", PACKAGE)
            except (RuntimeError, subprocess.TimeoutExpired): pass
            try: device.run("emu", "kill")
            except (RuntimeError, subprocess.TimeoutExpired): emulator.terminate()
            try: emulator.wait(timeout=30)
            except subprocess.TimeoutExpired: emulator.kill(); emulator.wait(timeout=10)
        emulator_log.close()


if __name__ == "__main__":
    main()
