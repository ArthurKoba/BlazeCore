# Android raw IP qualification

This opt-in test uses an existing Android API35 x86_64 AVD in read-only mode.
It builds its own disposable `com.blazecore.ipprobe` APK; Blazer is not changed.
The host peer drives awgtun directly in standard WG and AWG3.1 modes and does
not reuse BlazeCore's routing or packet codecs.

The APK establishes a real `VpnService` TUN with IPv4/IPv6 addresses, passes
its FD to JNI, and delegates encrypted socket protection to `VpnService.protect`.
An independent AF_PACKET helper runs as root **inside the test emulator** and
observes the exact original packets on the real TUN. This catches accidental
core-local echo handling when the raw client and host TUN share a local IP.

Each provider run requires exact TTL1/hop1 ICMP, protocol253 and unsolicited
UDP packets at TUN, kernel ICMP replies, application UDP exchanges in both
directions, a positive protected-socket callback, a captured unprotected
control that never reaches a physical host UDP guard, JNI stop and interface
cleanup. The APK reports a network change to the live JNI session and verifies
another UDP exchange through the same VPN interface. The second provider also exercises a new JNI/VPN session in the same
installed APK. An AVD run is not physical ARM64 hardware evidence.

Build the independent host fixture with the project's pinned compiler:

```powershell
cargo +1.99.1-x86_64-pc-windows-msvc build --locked -p blazecore-test-support --example android_ip_peer --target x86_64-pc-windows-msvc
```

Build a **fresh** Android x86_64 API26 JNI library, with the installed NDK and
pinned cargo-ndk4.1.2. A dev/debug0 cdylib is sufficient for packet semantics;
release optimization and packaging are separate checks. Preserve the exact
source/lock/ELF hashes and never substitute an older cached ELF.

```powershell
$env:ANDROID_NDK_HOME = 'C:/Development/Android/Sdk/ndk/27.2.12479018'
cargo +1.99.1-x86_64-pc-windows-msvc ndk -t x86_64 -P 26 -- rustc --locked --lib --crate-type cdylib
python tests/android_ip/run.py --library target/x86_64-linux-android/debug/libblazecore.so --peer target/x86_64-pc-windows-msvc/debug/examples/android_ip_peer.exe --out target/android-ip-qualification-run
```

SDK, NDK, JDK and existing AVD locations can be supplied as arguments. The runner
does not install SDK packages, alter persistent environment variables or stop
WSL/other emulators. It refuses to take over an already running selected serial.
It stops only its own peer and newly created read-only emulator. Use a new
artifact directory for every run. Results include ELF/APK/peer hashes, Android
fingerprint/ABI, captures, logcat and per-provider assertions. Generated APKs,
the test-only signing key and emulator state are not tracked in the repository.
