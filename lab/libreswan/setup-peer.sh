#!/usr/bin/env bash
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/libreswan/peers.env"
. "$LAB/lab.env"
. "$LAB/lib.sh"
need_root
role="${1:-}"
"$LAB/provision/setup-peer.sh" "$role"
case "$role" in
    ini)  my_ip="$INI_IP";  my_net="$LEFT_NET";  via="$WAN_LEFT_IP";  far_net="$RIGHT_NET"; far_lan="$RESP_LAN" ;;
    resp) my_ip="$RESP_IP"; my_net="$RIGHT_NET"; via="$WAN_RIGHT_IP"; far_net="$LEFT_NET";  far_lan="$INI_LAN" ;;
esac
ifc="$(iface_in "$my_net")"
networkd_dropin "$ifc" "[Address]
Address=$my_ip/$PREFIX_LEN

[Route]
Destination=$far_net
Gateway=$via
PreferredSource=$my_ip

[Route]
Destination=$far_lan
Type=blackhole
Metric=9999"
networkctl reload
ip route del blackhole "$far_lan" metric 0 2>/dev/null || true
ip route replace blackhole "$far_lan" metric 9999
systemctl disable --now strongswan.service >/dev/null 2>&1 || true
