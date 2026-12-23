#!/usr/bin/env bash
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/libreswan/peers.env"
. "$LAB/lab.env"
. "$LAB/lib.sh"

BASE=pqc-lsw
INI=pqc-lsw-ini
RESP=pqc-lsw-resp

exists()  { grep -qx "$1" <<<"$(limactl list --format '{{.Name}}' 2>/dev/null)"; }
running() { [ "$(limactl list --format '{{.Status}}' "$1" 2>/dev/null)" = "Running" ]; }
vm_root() { local vm="$1"; shift; limactl shell --workdir / "$vm" sudo "$@"; }

push_lab() {
    limactl shell --workdir / "$1" rm -rf /tmp/pqc-lab
    limactl cp -r "$LAB" "$1:/tmp/pqc-lab"
    vm_root "$1" sh -c "rm -rf '$LAB_VM_DIR' && cp -r /tmp/pqc-lab '$LAB_VM_DIR'"
}

cmd_build() {
    exists "$BASE" || limactl clone --tty=false pqc-base "$BASE" --start
    running "$BASE" || limactl start "$BASE"
    push_lab "$BASE"
    vm_root "$BASE" "$LAB_VM_DIR/libreswan/build-libreswan.sh"
}

cmd_peers() {
    exists "$INI" || exists "$RESP" && die "$INI or $RESP already exists"
    exists "$BASE" || die "$BASE does not exist (lsw.sh build)"
    running "$BASE" && limactl stop "$BASE"
    limactl clone --tty=false "$BASE" "$INI" --network "lima:$NET_LEFT" --start
    limactl clone --tty=false "$BASE" "$RESP" --network "lima:$NET_RIGHT" --start
    cmd_sync
    cmd_net
}

cmd_sync() {
    local vm
    for vm in "$INI" "$RESP" pqc-wan; do push_lab "$vm"; done
}

cmd_net() {
    vm_root "$INI" "$LAB_VM_DIR/libreswan/setup-peer.sh" ini
    vm_root "$RESP" "$LAB_VM_DIR/libreswan/setup-peer.sh" resp
}

check_peer() {
    local vm="$1" my_ip="$2" via="$3" peer_ip="$4" far_lan="$5" out ok=0
    running "$vm" || { warn "$vm is not running"; return 1; }
    out="$(vm_root "$vm" sh -c "ip -4 -o addr show; echo ROUTE \$(ip route get $peer_ip); \
        echo BLACKHOLE \$(ip route show type blackhole); echo NETNS \$(ip netns list); \
        echo STRONGSWAN \$(systemctl is-active strongswan)")"
    grep -q " $my_ip/" <<<"$out" || { warn "$vm: lab address $my_ip missing"; ok=1; }
    grep -q "^ROUTE .*via $via .*src $my_ip" <<<"$out" || { warn "$vm: $peer_ip is not routed via $via"; ok=1; }
    grep -q "^BLACKHOLE .*${far_lan%/*}" <<<"$out" || { warn "$vm: no blackhole route for $far_lan"; ok=1; }
    grep -Eq '^NETNS (.* )?lan( |$)' <<<"$out" || { warn "$vm: namespace lan missing"; ok=1; }
    grep -q '^STRONGSWAN inactive' <<<"$out" || { warn "$vm: strongSwan is running"; ok=1; }
    return "$ok"
}

cmd_net_check() {
    local bad=0 out
    out="$(vm_root pqc-wan sh -c 'ip -4 -o addr show; echo FORWARD $(sysctl -n net.ipv4.ip_forward); echo CMDLINE $(cat /proc/cmdline)')"
    grep -q " $WAN_LEFT_IP/" <<<"$out" && grep -q " $WAN_RIGHT_IP/" <<<"$out" || { warn "pqc-wan: lab address missing"; bad=1; }
    grep -q "^FORWARD 1" <<<"$out" || { warn "pqc-wan: forwarding is off"; bad=1; }
    grep -q "^CMDLINE .*nohlt" <<<"$out" || { warn "pqc-wan: idle polling is not active"; bad=1; }
    check_peer "$INI" "$INI_IP" "$WAN_LEFT_IP" "$RESP_IP" "$RESP_LAN" || bad=1
    check_peer "$RESP" "$RESP_IP" "$WAN_RIGHT_IP" "$INI_IP" "$INI_LAN" || bad=1
    [ "$bad" = 0 ] || die "Libreswan lab network incomplete (lsw.sh net)"
    info "Libreswan lab network OK"
}

cmd_clock() {
    local vm now before
    for vm in "$INI" "$RESP" pqc-wan; do
        before="$(vm_root "$vm" date +%s.%N)"
        now="$(perl -MTime::HiRes=time -e 'printf "%.3f", time')"
        vm_root "$vm" date -u -s "@$now" >/dev/null
        info "$vm: clock set from the host (was off by $(awk -v a="$before" -v b="$now" 'BEGIN { printf "%+.1f", a - b }') s)"
    done
}

cmd_stop() {
    local vm
    for vm in "$INI" "$RESP" "$BASE"; do running "$vm" && limactl stop "$vm"; done
    return 0
}

case "${1:-}" in
    build)     cmd_build ;;
    peers)     cmd_peers ;;
    sync)      cmd_sync ;;
    net)       cmd_net ;;
    net-check) cmd_net_check ;;
    clock)     cmd_clock ;;
    stop)      cmd_stop ;;
    *) die "usage: $0 build|peers|sync|net|net-check|clock|stop" ;;
esac
