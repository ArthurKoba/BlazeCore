#!/bin/sh
# All links, routes, filters, forwarding switches and journals are namespace-local.
set -eu
[ "$(id -u)" = 0 ] || { echo 'native L3 lab requires root' >&2; exit 1; }
[ "$#" = 2 ] || { echo 'usage: native_l3_lab.sh /absolute/blazecore peers|peers-v6|interfaces|bridge|bridge-awg|bridge-default|bridge-awg-default|origin|conflict|ambiguous|rollback|foreign|foreign-active|fence-io' >&2; exit 1; }
script=$(readlink -f "$0")
helper=$(dirname "$script")/native_l3_lab.py
binary=$(readlink -f "$1")
[ -x "$binary" ] || exit 1
case "$2" in peers|peers-v6|interfaces|bridge|bridge-awg|bridge-default|bridge-awg-default|origin|conflict|ambiguous|rollback|foreign|foreign-active|fence-io) ;; *) exit 1;; esac
for tool in ip wg nft unshare nsenter python3 timeout stdbuf; do command -v "$tool" >/dev/null; done
parent=$(readlink /proc/self/ns/net)
exec timeout -k 5 150 unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc sh -c '
set -eu
mount -t tmpfs -o mode=0755,size=16m tmpfs /run
exec python3 "$1" "$2" "$3" "$4"
' sh "$helper" "$binary" "$2" "$parent"
