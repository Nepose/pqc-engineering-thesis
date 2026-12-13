#!/usr/bin/env bash
# Network profiles on pqc-wan, applied to the egress of each interface (one per direction).
# Usage: sudo /opt/pqc-lab/profiles/apply.sh <profile> [<profile> ...]
#        LOSS=1 sudo .../apply.sh ltem mtu1280      (loss in % per direction, default 0)
#        MTU=1200 sudo .../apply.sh ltem fragdrop   (bottleneck MTU, default 1500)
#        sudo .../apply.sh show
#        DRY_RUN=1 .../apply.sh nbiot               (print the tc/ip/nft commands, change nothing, no root)
# Every call starts from a clean state ("lan") and applies the profiles left to right.
#
#   lan        no impairment, MTU 1500 (baseline)
#   ltem       LTE-M-like:  one-way delay 50 ms (RTT ~100 ms), 1 Mbit/s
#   nbiot      NB-IoT, coverage class CE0: one-way delay 1320 ms (RTT ~2.64 s), 22 kbit/s, no loss
#   nbiot-ce2  NB-IoT, coverage class CE2: one-way delay 4270 ms (RTT ~8.54 s), 22 kbit/s, no loss
#   mtu1280    same as MTU=1280
#   fragdrop   drop every IPv4 fragment, like a fragment-hostile firewall or NAT
#
# MTU=<n> (576..1500) sets the MTU of both pqc-wan interfaces: a bottleneck in the middle of
# the path while the peers stay at 1500, so the router answers oversized DF packets with
# "fragmentation needed" and fragments the others. It combines with every profile and with
# fragdrop. Values used in the measurement plan: 1500, 1400, 1280, 1200, 1100. If both
# "mtu1280" and MTU= are given they must agree.
#
# Sources of the values (chapter 5):
#  nbiot / nbiot-ce2, delay: median RTT of 2.64 s (CE0) and 8.54 s (CE2) from the ista /
#    Deutsche Telekom whitepaper "NarrowBand IoT delivers: insights from the largest NB-IoT
#    indoor measurement campaign", 2019, Table 2 (industry data, not peer-reviewed). netem
#    delays each direction, so one-way delay = RTT / 2 (1320 ms, 4270 ms); the ping frame's own
#    serialisation at 22 kbit/s adds ~71 ms to the RTT (profile-check.sh counts it).
#  nbiot, rate: UL/DL goodput 22.4 / 22.8 kbit/s, Matz et al., "A Systematic Analysis of
#    Narrowband IoT Quality of Service", Sensors 20(6):1636, 2020, doi 10.3390/s20061636.
#  nbiot, loss: 0 % by default. NB-IoT hides residual loss behind HARQ and RLC
#    retransmissions (Matz et al. saw no IP loss); that shows up as delay, which the RTT
#    already holds. LOSS=<p> still adds p % loss per direction.
#  ltem: nominal values (vendor material), no measured source. Only a plausible
#    order of magnitude between LAN and NB-IoT.
#
# netem queue: the default limit of 1000 packets is kept. It is a deep buffer (1000 x 1400 B
# at 22 kbit/s is minutes of queueing), but the bandwidth-delay product at 22 kbit/s x 4.27 s is
# only ~12 kB, about 10 full-size packets, far below 1000, so IKE traffic never drops at
# the queue and no larger limit is needed. Only a sender that overruns the rate for a long time
# (iperf3 at twice the rate in profile-check.sh) fills it, which is what that check wants.
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
DRY_RUN="${DRY_RUN:-0}"
if [ "$DRY_RUN" = 1 ]; then
    ifaces=(wan-left wan-right)
    run() { echo "+ $*"; }
else
    need_root
    . "$LAB_STATE_DIR/wan-ifaces.env" 2>/dev/null || die "run provision/setup-wan.sh first"
    ifaces=("$WAN_LEFT_IF" "$WAN_RIGHT_IF")
    run() { "$@"; }
fi
LOSS="${LOSS:-0}"
MTU="${MTU:-1500}"
case "$LOSS" in ''|*[!0-9.]*) die "LOSS must be a number (percent), got '$LOSS'" ;; esac
case "$MTU" in ''|*[!0-9]*) die "MTU must be an integer, got '$MTU'" ;; esac
{ [ "$MTU" -ge 576 ] && [ "$MTU" -le 1500 ]; } || die "MTU must be 576..1500, got $MTU"

clear_all() {
    local ifc
    for ifc in "${ifaces[@]}"; do
        run tc qdisc del dev "$ifc" root 2>/dev/null || true
        run ip link set dev "$ifc" mtu 1500
    done
    run nft delete table inet pqclab 2>/dev/null || true
}

# netem impairs only the IPv4 packets the router sends to a peer (INI_IP on the left, RESP_IP on
# the right). Everything else goes through an unimpaired band of a prio qdisc:
# - ARP. A radio bearer is IP end to end and has no ARP. With netem on ARP, the CE2 delay
#   (4.27 s one way) let neighbour entries expire between pings, and some packets waited for a
#   new ARP round trip and came 0.2-1.1 s late (profile-check of 13 Dec 2026).
# - Lima's management traffic (ssh to the router's own addresses). Under netem it shared the
#   22 kbit/s queue with the measured traffic, and one limactl shell call took 13 s under CE2.
netem_both() {
    local i ifc dst
    for i in 0 1; do
        ifc="${ifaces[$i]}"; dst=("$INI_IP" "$RESP_IP"); dst="${dst[$i]}"
        run tc qdisc replace dev "$ifc" root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        run tc qdisc add dev "$ifc" parent 1:2 handle 20: netem "$@"
        run tc filter add dev "$ifc" parent 1: protocol ip prio 1 u32 match ip dst "$dst/32" flowid 1:2
    done
}

show() {
    [ "$DRY_RUN" = 1 ] && return 0
    local ifc
    for ifc in "${ifaces[@]}"; do
        ip -br link show dev "$ifc"
        tc qdisc show dev "$ifc"
    done
    nft list table inet pqclab 2>/dev/null || echo "(no fragment filter)"
}

[ "$#" -gt 0 ] || { sed -n '2,8p' "$0"; exit 1; }
if [ "$1" = show ]; then show; exit 0; fi

clear_all
for profile in "$@"; do
    case "$profile" in
        lan)      ;;
        ltem)     netem_both delay 50ms rate 1mbit loss "${LOSS}%" ;;
        nbiot)    netem_both delay 1320ms rate 22kbit loss "${LOSS}%" ;;
        nbiot-ce2) netem_both delay 4270ms rate 22kbit loss "${LOSS}%" ;;
        mtu1280)
            [ "$MTU" = 1500 ] || [ "$MTU" = 1280 ] || die "mtu1280 contradicts MTU=$MTU"
            MTU=1280 ;;
        fragdrop)
            # Hooked before conntrack's defragmentation (priority -400), so fragments are still visible.
            if [ "$DRY_RUN" = 1 ]; then echo "+ nft -f - (table inet pqclab: drop ip frag-off & 0x3fff != 0)"; continue; fi
            nft -f - <<'EOF'
table inet pqclab {
    chain prerouting {
        type filter hook prerouting priority -450; policy accept;
        ip frag-off & 0x3fff != 0 counter drop
    }
}
EOF
            ;;
        *) die "unknown profile: $profile" ;;
    esac
    info "applied $profile"
done
if [ "$MTU" != 1500 ]; then
    for ifc in "${ifaces[@]}"; do run ip link set dev "$ifc" mtu "$MTU"; done
    info "applied MTU $MTU"
fi
show
