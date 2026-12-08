#!/bin/sh
# Alpine-Mini root lab. Requires iproute2-minimal, wireguard-tools-wg and util-linux-misc.
# Run `sh native_lab.sh missing /path/to/blazecore` before loading WireGuard in the guest.
# Run `sh native_lab.sh native /path/to/blazecore [path/to/native_probe]` with WireGuard loaded there.
# Use `native-v6` instead of `native` for protected IPv6 over IPv4 with an UP/keyless operator link.
# Use `native-v6-lifecycle` with native_probe to check reload, crash recovery and route drift.
# Use `native-v6-fence` with native_probe to check competing plaintext routes and policy drift.
# Use `native-awg` with native_probe, the AmneziaWG 3.1 module loaded, and awg in PATH.
# Use `native-awg-v6` for protected IPv6 over a fenced IPv6 underlay with the same profile.
# Run `sh native_lab.sh benchmark /path/to/blazecore /path/to/native_probe debug|release [native-first|raw-first [sustained]]`
# for a paired plain IPv4 pilot. Each row runs in fresh namespaces with the same test key material.
# Append `sustained` after the order for a release-only 10-second window per transport after warmup.
# Sustained summaries count one payload copy per fully verified echo. Latency uses all completed
# transactions (nearest rank). Process samples bracket the probe invocation, including warmup.
# For loader wrappers, set BLAZECORE_BENCH_CORE_ARTIFACT and BLAZECORE_BENCH_PROBE_ARTIFACT
# to the absolute ELF paths for hashing. The command still invokes the supplied launchers.
# Run `sh native_lab.sh benchmark-gotatun /path/to/baseline /path/to/candidate /path/to/native_probe [baseline-first|candidate-first]`
# with release builds. The sustained raw GotaTun workload runs twice per build in opposite pair orders.
# With wrappers, set BLAZECORE_BENCH_BASELINE_ARTIFACT and BLAZECORE_BENCH_CANDIDATE_ARTIFACT.
# Its summary samples only the core process CPU around the measured window; raw drops cover the arm lifetime.
set -eu

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

fail_with_log() {
    log=$1
    shift
    awk '
        FILENAME != ARGV[4] { if (length($0)) keys[++size] = $0; next }
        {
            for (i = 1; i <= size; i++) {
                while ((pos = index($0, keys[i])) != 0) {
                    $0 = substr($0, 1, pos - 1) "[redacted]" substr($0, pos + length(keys[i]))
                }
            }
            print
        }
    ' "$work/local.key" "$work/remote.key" "$work/psk" "$log" | tail -n 16 >&2
    fail "$@"
}

launch_isolated() {
    exec timeout -k 5 145 unshare --net --mount --propagation private --pid --fork \
        --kill-child --mount-proc -- sh "$script" --isolated "$outer_net" "$outer_mnt" "$@"
}

benchmark_sha256() {
    case "$1" in /*) ;; *) fail 'benchmark artifact paths must be absolute' ;; esac
    [ -f "$1" ] && [ -r "$1" ] || fail 'benchmark artifact must be a readable regular file'
    sum=$(sha256sum <"$1") || fail 'could not hash benchmark artifact'
    printf '%s\n' "${sum%% *}"
}

launch_gotatun_row() {
    case "$1" in
        baseline) entry=$baseline; artifact=$baseline_artifact ;;
        candidate) entry=$candidate; artifact=$candidate_artifact ;;
        *) fail 'invalid GotaTun benchmark variant' ;;
    esac
    export BLAZECORE_BENCH_CORE_ARTIFACT="$artifact"
    launch_isolated bench-raw "$entry" "$probe" release "$2-first" "$3" sustained "$1" "$4"
}

run_gotatun_pair() {
    (launch_gotatun_row "$1" "$1" 1 "$3")
    (launch_gotatun_row "$2" "$1" 2 "$3")
}

run_gotatun_benchmark() {
    baseline=$(readlink -f "$2")
    candidate=$(readlink -f "$3")
    probe=$(readlink -f "$4")
    for entry in "$baseline" "$candidate" "$probe"; do
        [ -f "$entry" ] && [ -x "$entry" ] || fail 'benchmark entrypoints must be executable files'
    done
    baseline_artifact=${BLAZECORE_BENCH_BASELINE_ARTIFACT:-$baseline}
    candidate_artifact=${BLAZECORE_BENCH_CANDIDATE_ARTIFACT:-$candidate}
    baseline_hash=$(benchmark_sha256 "$baseline_artifact") || exit 1
    candidate_hash=$(benchmark_sha256 "$candidate_artifact") || exit 1
    [ "$baseline_hash" != "$candidate_hash" ] || fail 'GotaTun benchmark requires different release artifacts'
    case "${5:-baseline-first}" in
        baseline-first) first=baseline; second=candidate ;;
        candidate-first) first=candidate; second=baseline ;;
        *) fail 'expected baseline-first or candidate-first' ;;
    esac
    run_gotatun_pair "$first" "$second" 1
    run_gotatun_pair "$second" "$first" 2
}

if [ "${1:-}" != --isolated ]; then
    case "${1:-}" in
        benchmark-gotatun)
            [ "$#" -ge 4 ] && [ "$#" -le 5 ] ||
                fail 'usage: sh native_lab.sh benchmark-gotatun /path/to/baseline /path/to/candidate /path/to/native_probe [baseline-first|candidate-first]'
            ;;
        benchmark)
            [ "$#" -ge 4 ] && [ "$#" -le 6 ] ||
                fail 'usage: sh native_lab.sh benchmark /path/to/blazecore /path/to/native_probe debug|release [native-first|raw-first [sustained]]'
            case "$4" in debug|release) ;; *) fail 'declare debug or release build profile' ;; esac
            order=${5:-native-first}
            case "$order" in
                native-first) first=bench-native; second=bench-raw ;;
                raw-first) first=bench-raw; second=bench-native ;;
                *) fail 'expected native-first or raw-first' ;;
            esac
            workload=short
            if [ "$#" -eq 6 ]; then
                [ "$4" = release ] && [ "$6" = sustained ] ||
                    fail 'the optional sustained workload requires a release build'
                workload=sustained
            fi
            ;;
        missing|native|native-v6|native-v6-lifecycle|native-v6-fence|native-awg|native-awg-v6)
            [ "$#" -ge 2 ] && [ "$#" -le 3 ] ||
                fail 'usage: sh native_lab.sh missing|native|native-v6|native-v6-lifecycle|native-v6-fence|native-awg|native-awg-v6 /path/to/blazecore [path/to/native_probe]'
            ;;
        *) fail 'expected missing, native, native-v6, native-v6-lifecycle, native-v6-fence, native-awg, native-awg-v6, benchmark or benchmark-gotatun' ;;
    esac
    [ "$(id -u)" = 0 ] || fail 'run in the Alpine-Mini guest as root'
    ip -Version | grep -q iproute2 || fail 'iproute2 is required'
    case "$1" in
        native-awg|native-awg-v6) awg --version >/dev/null || fail 'official awg CLI is required' ;;
        *) wg --version >/dev/null ;;
    esac
    script=$(readlink -f "$0")
    outer_net=$(readlink /proc/self/ns/net)
    outer_mnt=$(readlink /proc/self/ns/mnt)
    if [ "$1" = benchmark-gotatun ]; then
        run_gotatun_benchmark "$@"
        exit 0
    fi
    binary=$(readlink -f "$2")
    [ -x "$binary" ] || fail 'BlazeCore binary is not executable'
    probe=
    if [ "$#" -ge 3 ]; then
        [ "$1" != missing ] || fail 'native_probe is only available in native traffic modes'
        probe=$(readlink -f "$3")
        [ -f "$probe" ] && [ -x "$probe" ] || fail 'native_probe is not executable'
    fi
    case "$1" in
        native-v6-lifecycle|native-v6-fence|native-awg|native-awg-v6) [ -n "$probe" ] || fail "$1 requires native_probe" ;;
    esac
    if [ "$1" = benchmark ]; then
        (launch_isolated "$first" "$binary" "$probe" "$4" "$order" 1 "$workload")
        launch_isolated "$second" "$binary" "$probe" "$4" "$order" 2 "$workload"
    else
        launch_isolated "$1" "$binary" "$probe"
    fi
fi

case "$#" in 6|10|12) ;; *) fail 'invalid isolated invocation' ;; esac
[ "$(readlink /proc/self/ns/net)" != "$2" ] || fail 'network namespace is not private'
[ "$(readlink /proc/self/ns/mnt)" != "$3" ] || fail 'mount namespace is not private'
[ "$$" -eq 1 ] || fail 'PID namespace is not private'
[ "$(ip -o link show | wc -l)" -eq 1 ] || fail 'unexpected interfaces in test namespace'
mode=$4
outer_net=$2
binary=$5
probe=$6
comparison=
case "$mode" in
    bench-native|bench-raw)
        [ "$#" -ge 10 ] && [ -n "$probe" ] || fail 'invalid isolated benchmark invocation'
        build_profile=$7
        order=$8
        position=$9
        workload=${10}
        if [ "$#" -eq 12 ]; then
            case "$mode:$build_profile:$workload:${11}:${12}" in
                bench-raw:release:sustained:baseline:1|bench-raw:release:sustained:baseline:2|\
                bench-raw:release:sustained:candidate:1|bench-raw:release:sustained:candidate:2)
                    comparison=" variant=${11} pair=${12}" ;;
                *) fail 'invalid isolated GotaTun benchmark invocation' ;;
            esac
        fi
        ;;
    *) [ "$#" -eq 6 ] || fail 'unexpected isolated arguments' ;;
esac
device=bcnative0
alias=blazecore-native-lab
underlay=bcnunder0
remote_underlay=bcnunder1
remote_device=bcnpeer0
mark=0x4262
table=177
mtu=1408
listen_port=51820
wireguard_tool=wg
link_kind=wireguard
case "$mode" in
    native-awg|native-awg-v6) wireguard_tool=awg; link_kind=amneziawg ;;
esac
if [ "$mode" = native-awg-v6 ]; then
    outer_family=-6
    outer_prefix=fd88::/64
    outer_prefix_len=64
    outer_client=fd88::1
    outer_peer=fd88::2
    outer_client_host="[$outer_client]"
    outer_peer_host="[$outer_peer]"
    outer_loopback=::1
else
    outer_family=-4
    outer_prefix=192.0.2.0/30
    outer_prefix_len=30
    outer_client=192.0.2.1
    outer_peer=192.0.2.2
    outer_client_host=$outer_client
    outer_peer_host=$outer_peer
    outer_loopback=127.0.0.1
fi
case "$mode" in
    native-v6|native-v6-lifecycle|native-v6-fence|native-awg-v6)
        inner_family=-6
        client_ip=fd77::2
        peer_ip=fd77::1
        host_prefix=128
        probe_host="[$peer_ip]"
        ;;
    *)
        inner_family=-4
        client_ip=10.77.0.2
        peer_ip=10.77.0.1
        host_prefix=32
        probe_host=$peer_ip
        ;;
esac
client_cidr=$client_ip/$host_prefix
peer_cidr=$peer_ip/$host_prefix
probe_run=0

# Journal and generated test credentials live in this private mount namespace.
mount -t tmpfs -o mode=0755,size=1m tmpfs /run
umask 077
work=$(mktemp -d /run/native-lab.XXXXXX)
case "$mode" in
    bench-native|bench-raw)
        # Public fixture credentials are scoped to the isolated comparison pair.
        printf '%s\n' 'KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk=' >"$work/local.key"
        printf '%s\n' 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=' >"$work/remote.key"
        printf '%s\n' 'KysrKysrKysrKysrKysrKysrKysrKysrKysrKysrKys=' >"$work/psk"
        ;;
    *)
        "$wireguard_tool" genkey >"$work/local.key"
        "$wireguard_tool" genkey >"$work/remote.key"
        "$wireguard_tool" genpsk >"$work/psk"
        ;;
esac
local_public=$("$wireguard_tool" pubkey <"$work/local.key")
remote_public=$("$wireguard_tool" pubkey <"$work/remote.key")

write_plan() {
    {
        cat <<EOF
- global_settings:
    linux_wireguard:
      protected_table: 176
      interfaces:
        - role: client
EOF
        if [ "$inner_family" = -6 ]; then
            printf '%s\n' '          initial_state: up_keyless'
        fi
        cat <<EOF
          device_name: $device
          device_alias: $alias
          backend: $1
          private_key: "$(cat "$work/local.key")"
          listen_port: ${2:-$listen_port}
          mtu: $mtu
          addresses: [$client_cidr]
          routes: [$peer_cidr]
          underlay_device: $underlay
          underlay_routes: [{prefix: "$outer_prefix"}]
          underlay_mark: $((mark))
          underlay_table: $table
          peers:
            - public_key: "$remote_public"
              pre_shared_key: "$(cat "$work/psk")"
              endpoint: "$outer_peer_host:51821"
              allowed_ips: [$peer_cidr]
EOF
        if [ "$link_kind" = amneziawg ]; then
            cat <<'EOF'
          amnezia:
            version: '3.1'
            jc: 2
            jmin: 9
            jmax: 15
            s1: 12
            s2: 12
            s3: 12
            s4: 12
            h1: '101-110'
            h2: '201-210'
            h3: '301-310'
            h4: '401-410'
EOF
        fi
    } >"$work/config.yaml"
    "$binary" check "$work/config.yaml" >"$work/check.log" 2>&1 ||
        fail_with_log "$work/check.log" 'native preset failed config check'
}

write_raw_benchmark_plan() {
    cat >"$work/config.yaml" <<EOF
- stack: raw_ip
  device_fd: 0
  mtu: $mtu
  rules:
    - masks: "$peer_cidr"
      action: allow
      client_chain:
        address: "192.0.2.2:51821"
        bind_interface: "$underlay"
        protocol:
          type: wireguard
          backend: require_userspace
          private_key: "$(cat "$work/local.key")"
          public_key: "$remote_public"
          pre_shared_key: "$(cat "$work/psk")"
          addresses: [$client_cidr]
          allowed_ips: [$peer_cidr]
          mtu: $mtu
EOF
}

check_missing_family() {
    [ ! -d /sys/module/wireguard ] || fail 'WireGuard family can be registered in this guest'
    for policy in require_native prefer_native; do
        write_plan "$policy"
        status=0
        timeout -k 2 12 "$binary" --no-reload "$work/config.yaml" >"$work/core.log" 2>&1 || status=$?
        [ "$status" -eq 1 ] || fail_with_log "$work/core.log" \
            "$policy did not reject missing WireGuard at startup (status $status)"
        grep -Fq 'native Linux WireGuard is unavailable (kernel family is not registered)' \
            "$work/core.log" || fail_with_log "$work/core.log" "$policy did not report the missing family"
        if grep -Fq 'Servers ready' "$work/core.log"; then
            fail "$policy signaled readiness with no native family"
        fi
        [ ! -d /sys/module/wireguard ] || fail "$policy loaded the WireGuard module"
        printf 'missing native family rejected with %s\n' "$policy"
    done
}

peer() {
    nsenter -t "$peer_pid" -n -- "$@"
}

create_underlay() {
    ip link set lo up
    unshare --net -- sh -c 'touch "$1"; exec sleep 180' sh "$work/peer.ready" &
    peer_pid=$!
    for retry in $(seq 100); do
        [ ! -f "$work/peer.ready" ] || break
        sleep .05
    done
    [ -f "$work/peer.ready" ] || fail 'peer namespace did not start'
    [ "$(readlink /proc/self/ns/net)" != "$(readlink "/proc/$peer_pid/ns/net")" ] || fail 'peer namespace is not private'
    ip link add "$underlay" type veth peer name "$remote_underlay"
    ip link set "$remote_underlay" netns "$peer_pid"
    if [ "$outer_family" = -6 ]; then
        peer ip link set lo up
        ip link set "$underlay" up
        peer ip link set "$remote_underlay" up
        ip -6 addr add "$outer_client/$outer_prefix_len" dev "$underlay" nodad
        peer ip -6 addr add "$outer_peer/$outer_prefix_len" dev "$remote_underlay" nodad
    else
        ip address add "$outer_client/$outer_prefix_len" dev "$underlay"
        ip link set "$underlay" up
        peer ip link set lo up
        peer ip address add "$outer_peer/$outer_prefix_len" dev "$remote_underlay"
        peer ip link set "$remote_underlay" up
    fi
}

fence_underlay() {
    for family in -4 -6; do
        ip "$family" rule add pref 10 table local
        ip "$family" rule del pref 0 table local
        ip "$family" rule add pref 1 fwmark "$mark/0xffffffff" table "$table"
        ip "$family" route add unreachable default table "$table" metric 32760
        ip "$family" rule add pref 20 table 176
        ip "$family" route add unreachable default table 176 metric 32760
    done
    ip "$outer_family" route add "$outer_prefix" dev "$underlay" table "$table" src "$outer_client" metric 100
    marked_route=$(ip "$outer_family" route get "$outer_peer" mark "$mark")
    printf '%s\n' "$marked_route" | grep -Fq "dev $underlay" || fail 'marked peer route bypassed the underlay'
    if [ "$outer_family" = -6 ]; then
        printf '%s\n' "$marked_route" | grep -Fq "table $table" ||
            fail 'marked IPv6 peer route escaped the underlay table'
        printf '%s\n' "$marked_route" | grep -Fq "src $outer_client" ||
            fail 'marked IPv6 peer route selected an unexpected source'
    fi
    if ip "$outer_family" route get "$outer_loopback" mark "$mark" >/dev/null 2>&1; then
        fail 'marked traffic escaped the underlay table'
    fi
}

set_awg_shape() {
    # BlazeCore's jmax is exclusive; the kernel and awg use an inclusive maximum.
    "$@" jc 2 jmin 9 jmax 14 s1 12 s2 12 s3 12 s4 12 \
        h1 101-110 h2 201-210 h3 301-310 h4 401-410
}

create_operator_link() {
    ip link add "$device" type "$link_kind"
    ip link set "$device" alias "$alias"
    ip link set "$device" mtu "$mtu" addrgenmode none
    if [ "$link_kind" = amneziawg ]; then
        set_awg_shape awg set "$device"
    fi
    if [ "$inner_family" = -6 ]; then
        "$wireguard_tool" set "$device" listen-port "$listen_port" fwmark "$mark"
        ip link set "$device" up
        # Keep the main table limited to the explicit protected route.
        ip -6 addr add "$client_cidr" dev "$device" nodad noprefixroute
        ip -6 route add "$peer_cidr" dev "$device" table 176 metric 100 src "$client_ip"
    else
        ip -4 addr add "$client_cidr" dev "$device"
        # Keep the protected unicast route installed while the operator link is down.
        ip -4 route add "$peer_cidr" dev "$device" table 176 metric 100 scope host src "$client_ip"
    fi
}

create_kernel_peer() {
    case "$mode" in
        bench-native|bench-raw) set -- ;;
        *) set -- endpoint "$outer_client_host:$listen_port" ;;
    esac
    peer ip link add "$remote_device" type "$link_kind"
    peer ip link set "$remote_device" mtu "$mtu" addrgenmode none
    if [ "$inner_family" = -4 ]; then
        peer ip -4 addr add "$peer_cidr" dev "$remote_device"
    fi
    if [ "$link_kind" = amneziawg ]; then
        set_awg_shape peer awg set "$remote_device"
    fi
    peer "$wireguard_tool" set "$remote_device" private-key "$work/remote.key" listen-port 51821 \
        peer "$local_public" preshared-key "$work/psk" allowed-ips "$client_cidr" "$@"
    peer ip link set "$remote_device" up
    if [ "$inner_family" = -6 ]; then
        peer ip -6 addr add "$peer_cidr" dev "$remote_device" nodad noprefixroute
    fi
    peer ip "$inner_family" route add "$client_cidr" dev "$remote_device" src "$peer_ip"
}

has_up_flag() {
    grep -Eq '"flags"[[:space:]]*:[[:space:]]*\[[^]]*"UP"'
}

check_operator_empty() {
    operator_link=$(ip -j link show dev "$device") || fail 'operator WireGuard interface is missing'
    if [ "$inner_family" = -6 ]; then
        printf '%s\n' "$operator_link" | has_up_flag || fail 'operator WireGuard interface is not UP'
        expected_port=$listen_port
        expected_mark=$mark
    else
        if printf '%s\n' "$operator_link" | has_up_flag; then
            fail 'operator WireGuard interface is not DOWN'
        fi
        expected_port=0
        expected_mark=off
    fi
    [ "$("$wireguard_tool" show "$device" public-key)" = '(none)' ] || fail 'WireGuard identity was not cleared'
    [ "$("$wireguard_tool" show "$device" listen-port)" = "$expected_port" ] || fail 'operator WireGuard listen port differs'
    [ "$("$wireguard_tool" show "$device" fwmark)" = "$expected_mark" ] || fail 'operator WireGuard mark differs'
    [ -z "$("$wireguard_tool" show "$device" peers)" ] || fail 'WireGuard peer was not cleared'
}

operator_snapshot() {
    ip -j -details link show dev "$device"
    ip -o "$inner_family" addr show dev "$device"
    ip -o "$inner_family" route show dev "$device" table main
}

operator_snapshot_matches() {
    cmp -s "$work/before" "$work/after" && return 0
    [ "$inner_family" = -4 ] || return 1
    # Linux replaces the initial noop qdisc with noqueue on first activation.
    sed '1s/"qdisc":"noop"/"qdisc":"noqueue"/' "$work/before" >"$work/expected-after" ||
        return 1
    cmp -s "$work/expected-after" "$work/after"
}

wait_for_core_log() {
    for retry in $(seq 120); do
        if "$@"; then
            return 0
        fi
        kill -0 "$core_pid" 2>/dev/null || break
        sleep .1
    done
    fail_with_log "$core_log" 'native BlazeCore did not report the expected state'
}

ready_count() {
    grep -Fxc 'Servers ready' "$core_log" || :
}

saw_readiness() {
    [ "$(ready_count)" -ge "$1" ]
}

start_core() {
    core_log=$work/$1.log
    shift
    launch_core "$binary" "$@" --no-reload "$work/config.yaml"
}

launch_core() {
    : >"$core_log"
    RUST_LOG=info "$@" >>"$core_log" 2>&1 &
    core_pid=$!
    wait_for_core_log saw_readiness 1
}

stop_core() {
    kill -TERM "$core_pid"
    wait "$core_pid" || fail_with_log "$core_log" 'native BlazeCore did not stop gracefully'
}

ping_protected() {
    if [ "$inner_family" = -6 ]; then
        ping -6 "$@" -I "$client_ip" "$peer_ip"
    else
        ping "$@" -I "$client_ip" "$peer_ip"
    fi
}

check_native_packets() {
    [ "$("$wireguard_tool" show "$device" public-key)" = "$local_public" ] || fail 'native WireGuard key was not applied'
    [ "$("$wireguard_tool" show "$device" listen-port)" = "$listen_port" ] || fail 'native WireGuard listen port differs'
    [ "$("$wireguard_tool" show "$device" fwmark)" = "$mark" ] || fail 'native WireGuard mark was not applied'
    [ "$("$wireguard_tool" show "$device" peers)" = "$remote_public" ] || fail 'native WireGuard peer was not applied'
    ip "$inner_family" route get "$peer_ip" | grep -Fq "dev $device"
    ping_protected -n -W 2 -c 3 -s 256
    "$wireguard_tool" show "$device" latest-handshakes | awk 'NF == 2 && $2 > 0 { ok=1 } END { exit !ok }'
    "$wireguard_tool" show "$device" transfer | awk 'NF == 3 && $2 >= 256 && $3 >= 256 { ok=1 } END { exit !ok }'
    peer "$wireguard_tool" show "$remote_device" transfer | awk 'NF == 3 && $2 >= 256 && $3 >= 256 { ok=1 } END { exit !ok }'
}

stop_echo_probe() {
    [ -n "${echo_pid:-}" ] || return 0
    kill -TERM "$echo_pid" 2>/dev/null || :
    wait "$echo_pid" 2>/dev/null || :
    echo_pid=
}

start_echo_probe() {
    probe_run=$((probe_run + 1))
    probe_ready=$work/probe-$probe_run.ready
    probe_log=$work/probe-$probe_run.log
    : >"$probe_ready"
    "$@" >>"$probe_ready" 2>"$probe_log" &
    echo_pid=$!
    trap stop_echo_probe 0
    for retry in $(seq 100); do
        if read -r tcp_port udp_port <"$probe_ready"; then
            return 0
        fi
        kill -0 "$echo_pid" 2>/dev/null || break
        sleep .05
    done
    fail_with_log "$probe_log" 'native TCP/UDP echo peer did not become ready'
}

read_peer_counters() {
    awk -v key="$1" '
        NF == 3 && $1 == key && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { rx=$2; tx=$3; matches++ }
        END { if (matches != 1) exit 1; print rx, tx }
    '
}

transfer_counters() {
    "$wireguard_tool" show "$device" transfer | read_peer_counters "$remote_public" || return 1
    peer "$wireguard_tool" show "$remote_device" transfer | read_peer_counters "$local_public"
}

check_transfer_deltas() {
    printf '%s\n%s\n' "$1" "$2" | awk -v protocol="$3" -v minimum="$4" '
        NR <= 2 { rx[NR]=$1; tx[NR]=$2; next }
        {
            read_delta=$1-rx[NR-2]
            write_delta=$2-tx[NR-2]
            side=NR == 3 ? "core" : "peer"
            printf "native %s %s WireGuard delta rx=%.0f tx=%.0f\n", protocol, side, read_delta, write_delta
            if (read_delta < minimum || write_delta < minimum) failed=1
        }
        END { exit (failed || NR != 4) }
    '
}

check_transport() {
    before_probe=$(transfer_counters) || fail "could not read $1 baseline WireGuard counters"
    payload_bytes=$("$probe" "$1" "$client_ip" "$probe_host:$2") || fail "native $1 echo failed"
    printf '%s\n' "$payload_bytes" | grep -Eq '^[1-9][0-9]*$' ||
        fail "native $1 echo did not report payload bytes"
    after_probe=$(transfer_counters) || fail "could not read $1 final WireGuard counters"
    check_transfer_deltas "$before_probe" "$after_probe" "$1" "$payload_bytes" ||
        fail "native $1 echo did not advance every WireGuard counter by its payload size"
}

check_native_transports() {
    start_echo_probe nsenter -t "$peer_pid" -n -- "$probe" serve "$peer_ip" "$client_ip"
    check_transport tcp "$tcp_port"
    check_transport udp "$udp_port"
    stop_echo_probe
    trap - 0
}

prepare_native_fixture() {
    [ -d "/sys/module/$link_kind" ] || fail "load $link_kind in the Alpine-Mini guest before this case"
    write_plan require_native
    create_underlay
    fence_underlay
    create_operator_link
    create_kernel_peer
    check_operator_empty
    operator_snapshot >"$work/before"
    if [ "$link_kind" = amneziawg ]; then
        # Capture only the verified keyless operator interface in private /run.
        awg showconf "$device" >"$work/awg-before"
        check_awg_shape "$work/awg-before"
    fi
}

check_awg_shape() {
    awk '
        BEGIN {
            expected["Jc"]=2; expected["Jmin"]=9; expected["Jmax"]=14
            expected["S1"]=12; expected["S2"]=12; expected["S3"]=12; expected["S4"]=12
            expected["H1"]="101-110"; expected["H2"]="201-210"
            expected["H3"]="301-310"; expected["H4"]="401-410"
        }
        $1 in expected {
            if (NF != 3 || $2 != "=" || $3 != expected[$1] || seen[$1]++) bad=1
        }
        END {
            for (field in expected)
                if (!seen[field]) bad=1
            exit !!bad
        }
    ' "$1" || fail 'operator AmneziaWG shaping fields differ from the fixture'
}

check_awg_profile_rejection() {
    sed 's/^            jmin: 9$/            jmin: 10/' "$work/config.yaml" >"$work/awg-mismatch.yaml"
    core_log=$work/awg-mismatch.log
    status=0
    timeout -k 2 12 "$binary" --no-reload "$work/awg-mismatch.yaml" >"$core_log" 2>&1 || status=$?
    [ "$status" -eq 1 ] && [ "$(ready_count)" = 0 ] &&
        grep -Fq 'operator AmneziaWG profile does not match configuration' "$core_log" ||
        fail_with_log "$core_log" 'native AmneziaWG did not reject a mismatched profile'
    check_clean_shutdown
    cmp -s "$work/before" "$work/after" || fail 'mismatched AmneziaWG profile changed the operator link'
    printf '%s mismatched profile rejected before readiness\n' "$mode"
}

lease_path() {
    find /run/blazecore -name '*-wireguard.json' -print
}

check_clean_shutdown() {
    check_operator_empty
    operator_snapshot >"$work/after"
    if ! operator_snapshot_matches; then
        {
            printf '%s\n' 'Operator interface before activation'
            cat "$work/before"
            printf '%s\n' 'Operator interface after shutdown'
            cat "$work/after"
        } >&2
        fail 'operator link identity, address or route changed'
    fi
    if [ "$link_kind" = amneziawg ]; then
        awg showconf "$device" >"$work/awg-after"
        cmp -s "$work/awg-before" "$work/awg-after" ||
            fail 'operator AmneziaWG shaping changed after cleanup'
    fi
    remaining_lease=$(lease_path) || fail 'could not inspect the native journal after cleanup'
    [ -z "$remaining_lease" ] || fail 'native journal remained after cleanup'
    check_protected_denied
}

check_protected_denied() {
    if ping_protected -n -W 1 -c 1 >/dev/null 2>&1; then
        fail 'protected traffic survived native shutdown'
    fi
    kill -0 "$peer_pid" 2>/dev/null || fail 'kernel peer exited during the shutdown probe'
    peer ip -j link show dev "$remote_device" | has_up_flag ||
        fail 'kernel peer was not UP after the shutdown probe'
}

check_awg_v6_endpoints() {
    awg show "$device" endpoints | awk -v key="$remote_public" -v endpoint="$outer_peer_host:51821" \
        '$1 == key && $2 == endpoint { ok=1 } END { exit !ok }' ||
        fail 'native AmneziaWG did not use the IPv6 peer endpoint'
    peer awg show "$remote_device" endpoints |
        awk -v key="$local_public" -v endpoint="$outer_client_host:$listen_port" \
            '$1 == key && $2 == endpoint { ok=1 } END { exit !ok }' ||
        fail 'kernel peer did not observe the native IPv6 client endpoint'
}

check_native() {
    prepare_native_fixture
    if [ "$link_kind" = amneziawg ]; then
        check_awg_profile_rejection
    fi
    start_core core
    check_native_packets
    if [ -n "$probe" ]; then
        check_native_transports
    fi
    if [ "$mode" = native-awg-v6 ]; then
        check_awg_v6_endpoints
    fi
    stop_core
    check_clean_shutdown
    if [ "$link_kind" = amneziawg ]; then
        printf '%s ICMP, TCP and UDP traffic and shaping-preserving cleanup passed\n' "$mode"
    elif [ "$inner_family" = -6 ]; then
        printf '%s\n' 'native-v6 protected traffic and UP/keyless shutdown passed'
    else
        printf '%s\n' 'native traffic and identity-preserving shutdown passed'
    fi
}

check_reload() {
    reload_baseline=$(transfer_counters) || fail 'could not read pre-reload counters'
    kill -HUP "$core_pid"
    wait_for_core_log saw_readiness 2
    [ "$(ready_count)" = 2 ] || fail 'unexpected readiness count after unchanged reload'
    check_reload_session unchanged

    reload_baseline=$(transfer_counters) || fail 'could not read pre-rejection counters'
    write_plan require_native 51822
    kill -HUP "$core_pid"
    wait_for_core_log grep -Fq \
        'Reload rejected; current servers retained: Linux WireGuard preset changes require a restart' "$core_log"
    [ "$(ready_count)" = 2 ] || fail 'changed preset unexpectedly signaled readiness'
    check_reload_session rejected
    write_plan require_native
}

check_reload_session() {
    reload_actual=$(transfer_counters) || fail "could not read $1 reload counters"
    check_transfer_deltas "$reload_baseline" "$reload_actual" "$1-reload" 0 ||
        fail "$1 reload reset WireGuard counters"
    check_native_packets
    check_native_transports
    printf 'native-v6 %s reload preserved the active tunnel\n' "$1"
}

crash_core() {
    crash_lease=$(lease_path)
    [ -f "$crash_lease" ] || fail 'native journal was missing before SIGKILL'
    kill -KILL "$core_pid"
    status=0
    wait "$core_pid" || status=$?
    [ "$status" -eq 137 ] || fail_with_log "$core_log" "unexpected crash exit: $status"
    [ -f "$crash_lease" ] || fail 'native journal disappeared after SIGKILL'
    check_native_packets
}

check_recovery_before_reactivation() {
    start_echo_probe "$probe" serve 127.0.0.1 127.0.0.1
    printf '%s\n' "$tcp_port" | grep -Eq '^[1-9][0-9]*$' ||
        fail 'invalid conflicting loopback port'
    # This extra listener fails after journal recovery and before network activation.
    cat >>"$work/config.yaml" <<EOF
- address: "127.0.0.1:$tcp_port"
  protocol:
    type: forward
    target: "127.0.0.1:9"
  rules: allow-all-direct
EOF
    core_log=$work/recovery-conflict.log
    status=0
    LC_ALL=C timeout -k 2 15 "$binary" --no-reload "$work/config.yaml" >"$core_log" 2>&1 || status=$?
    [ "$status" -eq 1 ] && grep -Fq 'Address already in use' "$core_log" &&
        [ "$(ready_count)" = 0 ] ||
        fail_with_log "$core_log" 'recovery did not reach the reserved loopback listener conflict'
    kill -0 "$echo_pid" 2>/dev/null || fail 'reserved loopback listener exited during crash recovery'
    check_clean_shutdown
    stop_echo_probe
    trap - 0
    write_plan require_native
    printf '%s\n' 'native-v6 crash recovery cleared the lease before reactivation'
}

check_route_drift() {
    drift_lease=$(lease_path)
    [ -f "$drift_lease" ] || fail 'native journal was missing before route drift'
    cp "$drift_lease" "$work/drift-lease.before"
    ip -6 route del "$peer_cidr" dev "$device" table 176
    wait_for_core_log grep -Fq \
        'managed network changed: protected native table requires every configured route and unreachable fallback' "$core_log"
    status=0
    wait "$core_pid" || status=$?
    [ "$status" -eq 1 ] || fail_with_log "$core_log" "unexpected route drift exit: $status"
    check_operator_empty
    cmp -s "$work/drift-lease.before" "$drift_lease" ||
        fail 'native journal changed or disappeared after operator route drift'
    remaining_routes=$(ip -o -6 route show dev "$device" table main) ||
        fail 'could not inspect routes after operator route drift'
    [ -z "$remaining_routes" ] ||
        fail 'native cleanup restored an operator-owned route'
    check_protected_denied
    printf '%s\n' 'native-v6 route drift cleared keys and retained the lease'
}

check_native_lifecycle() {
    prepare_native_fixture
    start_core reload
    check_native_packets
    check_native_transports
    check_reload
    stop_core
    check_clean_shutdown
    printf '%s\n' 'native-v6 normal cleanup preserved the operator preset'

    start_core crash
    check_native_packets
    crash_core
    check_recovery_before_reactivation

    start_core recovered
    check_native_packets
    check_native_transports
    check_route_drift

    ip -6 route add "$peer_cidr" dev "$device" table 176 metric 100 src "$client_ip"
    check_operator_empty
    start_core restored-route
    check_native_packets
    check_native_transports
    stop_core
    check_clean_shutdown
    printf '%s\n' 'native-v6 recovered the retained lease after restoring the operator route'
    printf '%s\n' 'native-v6 reload, shutdown, crash recovery and route drift passed'
}

expect_protected_scope_rejection() {
    core_log=$work/$1.log
    status=0
    timeout -k 2 12 "$binary" --no-reload "$work/config.yaml" >"$core_log" 2>&1 || status=$?
    [ "$status" -eq 1 ] && [ "$(ready_count)" = 0 ] && grep -Fq "$2" "$core_log" ||
        fail_with_log "$core_log" "native fixture did not reject $1 before readiness"
    check_operator_empty
    operator_snapshot >"$work/after"
    cmp -s "$work/before" "$work/after" || fail 'rejected scope changed the operator interface'
    remaining_lease=$(lease_path) || fail 'could not inspect the native journal after rejection'
    [ -z "$remaining_lease" ] || fail 'rejected scope acquired a native lease'
}

check_native_plaintext_fence() {
    prepare_native_fixture
    ip -6 route add "$peer_cidr" dev "$underlay" table 176 metric 4096
    expect_protected_scope_rejection competing-main 'protected table contains an unexpected native route'
    ip -6 route del "$peer_cidr" dev "$underlay" table 176 metric 4096

    ip -6 route add "$peer_cidr" dev "$underlay" table 178
    ip -6 rule add pref 5 fwmark 0/0xffffffff to "$peer_cidr" table 178
    expect_protected_scope_rejection competing-rule 'requires unmarked traffic to look up local then protected then main'
    ip -6 rule del pref 5 fwmark 0/0xffffffff to "$peer_cidr" table 178
    printf '%s\n' 'native-v6 competing main route and unmarked rule rejected before readiness'

    start_core protected
    check_native_packets
    check_native_transports
    drift_lease=$(lease_path)
    [ -f "$drift_lease" ] || fail 'native journal was missing before policy drift'
    cp "$drift_lease" "$work/drift-lease.before"
    ip -6 rule add pref 5 fwmark 0/0xffffffff to "$peer_cidr" table 178
    wait_for_core_log grep -Fq \
        'managed network changed: operator WireGuard requires unmarked traffic to look up local then protected then main' "$core_log"
    status=0
    wait "$core_pid" || status=$?
    [ "$status" -eq 1 ] || fail_with_log "$core_log" "unexpected policy drift exit: $status"
    check_operator_empty
    cmp -s "$work/drift-lease.before" "$drift_lease" ||
        fail 'native journal changed or disappeared after operator policy drift'

    ip -6 rule del pref 5 fwmark 0/0xffffffff to "$peer_cidr" table 178
    ip -6 route del "$peer_cidr" dev "$underlay" table 178
    check_protected_denied
    start_core restored-policy
    check_native_packets
    check_native_transports
    stop_core
    check_clean_shutdown
    printf '%s\n' 'native-v6 policy drift cleared keys and restored scope permitted restart'
}

benchmark_process_sample() {
    process_dir=/proc/$core_pid
    process_ticks=$(awk '{ sub(/^.*\) /, ""); printf "%.0f\n", $12 + $13 }' "$process_dir/stat") || return 1
    rss_kib=$(awk '/^VmRSS:/ { print $2 }' "$process_dir/status") || return 1
    [ -n "$rss_kib" ] || return 1
    fd_count=$(find "$process_dir/fd" -maxdepth 1 -type l | wc -l)
    guest_metric=
    if [ -z "$comparison" ]; then
        guest_ticks=$(awk '$1 == "cpu" { printf "%.0f\n", $2 + $3 + $4 + $7 + $8 + $9; exit }' /proc/stat) || return 1
        [ -n "$guest_ticks" ] || return 1
        guest_metric=" guest_busy_ticks_total=$guest_ticks"
    fi
    printf 'wg_bench resources %s protocol=%s phase=%s core_cpu_ticks_total=%s%s core_rss_kib=%s core_fds=%s\n' \
        "$benchmark_row" "$1" "$2" "$process_ticks" "$guest_metric" "$rss_kib" "$fd_count"
}

benchmark_verify_echo() {
    before_probe=$(peer wg show "$remote_device" transfer | read_peer_counters "$local_public") ||
        fail "could not read $1 baseline kernel peer counters"
    payload_bytes=$("$probe" "$1" "$client_ip" "$probe_host:$2") || fail "benchmark $1 echo failed"
    printf '%s\n' "$payload_bytes" | grep -Eq '^[1-9][0-9]*$' || fail "invalid benchmark $1 byte count"
    after_probe=$(peer wg show "$remote_device" transfer | read_peer_counters "$local_public") ||
        fail "could not read $1 final kernel peer counters"
    printf '%s\n%s\n' "$before_probe" "$after_probe" | awk -v minimum="$payload_bytes" '
        NR == 1 { rx=$1; tx=$2; next }
        { ok=($1-rx >= minimum && $2-tx >= minimum) }
        END { exit !(NR == 2 && ok) }
    ' || fail "benchmark $1 echo did not traverse the kernel peer"
}

benchmark_raw_totals() {
    raw_drops=$(awk '
        /Raw IP TUN stopped, packet drops=[0-9]+$/ {
            sub(/^.*Raw IP TUN stopped, packet drops=/, "")
            drops=$0
            matches++
        }
        END { if (matches != 1) exit 1; print drops }
    ' "$core_log") || fail 'could not read raw runtime packet-drop total'
    printf 'wg_bench raw_runtime %s packet_drops_total=%s\n' "$benchmark_row" "$raw_drops"
}

benchmark_measure() {
    benchmark_process_sample "$1" before || fail "could not read core process before $1"
    samples_log=$work/measure-$1.jsonl
    status=0
    if [ "$workload" = sustained ]; then
        row_kind=summary
        expected_rows=1
        "$probe" "sustain-$1" "$client_ip" "$probe_host:$2" "$warmups" >"$samples_log" || status=$?
    else
        row_kind=sample
        expected_rows=$samples
        "$probe" "measure-$1" "$client_ip" "$probe_host:$2" "$warmups" "$samples" >"$samples_log" || status=$?
    fi
    awk -v kind="$row_kind" -v row="$benchmark_row" \
        '{ printf "wg_bench %s %s %s\n", kind, row, $0 }' "$samples_log"
    [ "$status" -eq 0 ] && [ "$(wc -l <"$samples_log")" -eq "$expected_rows" ] ||
        fail "benchmark $1 measurement failed or incomplete (status $status)"
    benchmark_process_sample "$1" after || fail "could not read core process after $1"
}

benchmark_metadata() {
    binary_sum=$(benchmark_sha256 "${BLAZECORE_BENCH_CORE_ARTIFACT:-$binary}") || exit 1
    probe_sum=$(benchmark_sha256 "${BLAZECORE_BENCH_PROBE_ARTIFACT:-$probe}") || exit 1
    binary_entry_sum=$(benchmark_sha256 "$binary") || exit 1
    probe_entry_sum=$(benchmark_sha256 "$probe") || exit 1
    printf 'wg_bench row %s order=%s kernel=%s arch=%s build_profile_declared=%s ' \
        "$benchmark_row" "$order" "$(uname -r)" "$(uname -m)" "$build_profile"
    printf 'binary_sha256=%s probe_sha256=%s binary_entry_sha256=%s probe_entry_sha256=%s ' \
        "$binary_sum" "$probe_sum" "$binary_entry_sum" "$probe_entry_sum"
    if [ "$workload" = sustained ]; then
        printf 'mtu=%s workers=1 warmups=%s workload=sustained memory_scope=core-process\n' "$mtu" "$warmups"
    else
        printf 'mtu=%s workers=1 warmups=%s samples_per_transport=%s memory_scope=core-process\n' \
            "$mtu" "$warmups" "$samples"
    fi
}

check_benchmark() {
    [ -d /sys/module/wireguard ] || fail 'load WireGuard in the Alpine-Mini guest before this case'
    warmups=2
    samples=8
    if [ "$mode" = bench-native ]; then
        provider=linux-kernel
        tunnel_device=$device
        prepare_native_fixture
    else
        provider=userspace-gotatun
        tunnel_device=bcbench0
        write_raw_benchmark_plan
        create_underlay
        fence_underlay
        create_kernel_peer
    fi
    benchmark_row="provider=$provider position=$position$comparison"
    peer wg show "$remote_device" endpoints | awk -v key="$local_public" \
        '$1 == key && $2 == "(none)" { ok=1 } END { exit !ok }' || fail 'kernel peer endpoint was preset'
    benchmark_metadata
    if [ "$mode" = bench-native ]; then
        start_core benchmark -t 1
    else
        core_log=$work/benchmark.log
        launch_core "$probe" attach "$outer_net" "$binary" "$work/config.yaml"
    fi
    if [ -n "$comparison" ]; then
        export BLAZECORE_BENCH_CORE_PID=$core_pid
    fi
    ip -4 route get "$peer_ip" | grep -Fq "dev $tunnel_device" || fail 'protected route points outside the tunnel'
    echo_mode=serve
    if [ "$workload" = sustained ]; then
        echo_mode=serve-sustained
    fi
    start_echo_probe nsenter -t "$peer_pid" -n -- "$probe" "$echo_mode" "$peer_ip" "$client_ip"
    benchmark_verify_echo tcp "$tcp_port"
    benchmark_verify_echo udp "$udp_port"
    peer wg show "$remote_device" endpoints | awk -v key="$local_public" \
        '$1 == key && $2 ~ /^192\.0\.2\.1:[1-9][0-9]*$/ { ok=1 } END { exit !ok }' ||
        fail 'kernel peer did not learn the client endpoint'
    benchmark_measure tcp "$tcp_port"
    benchmark_measure udp "$udp_port"
    stop_echo_probe
    trap - 0
    stop_core
    if [ "$mode" = bench-native ]; then
        check_clean_shutdown
    else
        if ip link show dev "$tunnel_device" >/dev/null 2>&1; then
            fail 'inherited TUN remained after raw shutdown'
        fi
        check_protected_denied
    fi
    if [ -n "$comparison" ]; then
        benchmark_raw_totals
    fi
    printf 'wg_bench complete %s\n' "$benchmark_row"
}

case "$mode" in
    missing) check_missing_family ;;
    native|native-v6|native-awg|native-awg-v6) check_native ;;
    native-v6-lifecycle) check_native_lifecycle ;;
    native-v6-fence) check_native_plaintext_fence ;;
    bench-native|bench-raw) check_benchmark ;;
    *) fail 'invalid mode' ;;
esac
