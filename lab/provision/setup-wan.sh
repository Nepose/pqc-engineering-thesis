#!/usr/bin/env bash
# Step L2 on pqc-wan: router between the measured networks. Idempotent.
# Usage: sudo /opt/pqc-lab/provision/setup-wan.sh
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
need_root
"$LAB/provision/freeze-packages.sh"

# tshark decodes the captures here, next to the pcaps (checks/tunnel-check.sh).
tools=(tcpdump nft ethtool tshark)
for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null && continue
    info "installing tcpdump, nftables, ethtool, tshark"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends tcpdump nftables ethtool tshark
    break
done

left="${PQC_LEFT_IF:-$(iface_in "$LEFT_NET")}"
right="${PQC_RIGHT_IF:-$(iface_in "$RIGHT_NET")}"
[ -n "$left" ] && [ -n "$right" ] || die "measured interfaces not found (set PQC_LEFT_IF / PQC_RIGHT_IF)"
info "left: $left, right: $right"

ip addr replace "$WAN_LEFT_IP/$PREFIX_LEN" dev "$left"
ip addr replace "$WAN_RIGHT_IP/$PREFIX_LEN" dev "$right"
# The same addresses for networkd, so a restart of networkd keeps them (lib.sh).
networkd_dropin "$left"  "[Address]
Address=$WAN_LEFT_IP/$PREFIX_LEN"
networkd_dropin "$right" "[Address]
Address=$WAN_RIGHT_IP/$PREFIX_LEN"
networkctl reload
sysctl -q -w net.ipv4.ip_forward=1 \
    net.ipv4.conf.all.send_redirects=0 \
    "net.ipv4.conf.$left.send_redirects=0" "net.ipv4.conf.$right.send_redirects=0"

# Captures must show packets as they cross the wire: no offload merging or splitting.
for ifc in "$left" "$right"; do
    for feature in gro gso tso lro; do
        ethtool -K "$ifc" "$feature" off 2>/dev/null || warn "$ifc: cannot turn $feature off"
    done
done

# An idle vCPU halts, and under the hypervisor it wakes up late: netem then added 2-9 ms
# per direction to the configured delay. "nohlt" makes the idle loop poll instead, so the
# router releases packets on time. Only here: on the peers it changed nothing (step L7).
grub_dropin=/etc/default/grub.d/99-pqc-idle-poll.cfg
if [ ! -f "$grub_dropin" ]; then
    echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT nohlt"' > "$grub_dropin"
    update-grub 2>/dev/null
fi
grep -qw nohlt /proc/cmdline || warn "idle polling not active yet: restart pqc-wan (limactl stop/start)"

install -d -m 755 "$LAB_STATE_DIR"
printf 'WAN_LEFT_IF=%s\nWAN_RIGHT_IF=%s\n' "$left" "$right" > "$LAB_STATE_DIR/wan-ifaces.env"
info "interfaces recorded in $LAB_STATE_DIR/wan-ifaces.env (used by profiles/apply.sh)"
