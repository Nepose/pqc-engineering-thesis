#!/usr/bin/env bash
# Chooses which charon build the strongswan service runs on this peer (measurement M1/M2).
# Usage: sudo /opt/pqc-lab/swanctl/daemon.sh stock|fix|status
#   stock   /usr/sbin/charon-systemd (provision/build-strongswan.sh), the default
#   fix     /opt/strongswan-fix/sbin/charon-systemd (provision/build-variant.sh --variant patch)
#   status  prints "<build> <path of the running charon> <libstrongswan-ml.so it has mapped>"
# Everything else stays the same for both builds: the unit, its cgroup (charon CPU in
# peer.py), /etc/strongswan.conf with the lab drop-ins, the swanctl configuration, the stock
# swanctl and the VICI socket /var/run/charon.vici. The fix build reads /etc/strongswan.conf
# through STRONGSWAN_CONF, and a drop-in pins its VICI socket to the stock path (its own
# default is under its prefix). Only the charon binary and its libraries and plugins differ.
# Restarts strongswan only when the build changes. Run it on both peers with the same build.
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
need_root

FIX_PREFIX="/opt/strongswan-fix"
unit_dropin="/etc/systemd/system/strongswan.service.d/zz-pqc-build.conf"
conf_dropin="/etc/strongswan.d/zz-pqc-build.conf"

running() {
    local pid exe ml
    pid="$(systemctl show -p MainPID --value strongswan)"
    [ "$pid" != 0 ] || { echo "none - -"; return; }
    exe="$(readlink "/proc/$pid/exe")"
    ml="$(awk '/libstrongswan-ml\.so/ { print $6; exit }' "/proc/$pid/maps")"
    case "$exe" in "$FIX_PREFIX"/*) echo "fix $exe ${ml:--}" ;; *) echo "stock $exe ${ml:--}" ;; esac
}

case "${1:-}" in
    status) running; exit 0 ;;
    stock)
        changed=0
        [ ! -e "$unit_dropin" ] || { rm -f "$unit_dropin"; changed=1; }
        [ ! -e "$conf_dropin" ] || { rm -f "$conf_dropin"; changed=1; }
        ;;
    fix)
        [ -x "$FIX_PREFIX/sbin/charon-systemd" ] \
            || die "no $FIX_PREFIX/sbin/charon-systemd (run provision/build-variant.sh --variant patch)"
        install -d -m 755 "$FIX_PREFIX/run" "$(dirname "$unit_dropin")"
        unit="[Service]
Environment=STRONGSWAN_CONF=/etc/strongswan.conf
ExecStart=
ExecStart=$FIX_PREFIX/sbin/charon-systemd
"
        conf="charon { plugins { vici { socket = unix:///var/run/charon.vici } } }
"
        changed=0
        [ "$(cat "$unit_dropin" 2>/dev/null)
" = "$unit" ] || { printf '%s' "$unit" > "$unit_dropin"; changed=1; }
        [ "$(cat "$conf_dropin" 2>/dev/null)
" = "$conf" ] || { printf '%s' "$conf" > "$conf_dropin"; changed=1; }
        ;;
    *) die "usage: $0 stock|fix|status" ;;
esac

if [ "$changed" = 1 ]; then
    systemctl daemon-reload
    systemctl restart strongswan
fi
now="$(running)"
[ "${now%% *}" = "$1" ] || die "strongswan runs the ${now%% *} build, wanted $1 ($now)"
case "$1" in fix) [[ "$now" == *"$FIX_PREFIX/"*libstrongswan-ml.so ]] || die "the fix build did not map its own ML-KEM plugin: $now" ;; esac
echo "$now"
