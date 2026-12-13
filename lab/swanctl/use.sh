#!/usr/bin/env bash
# Activates one configuration on this peer: credentials, connection, reload.
# Usage: sudo /opt/pqc-lab/swanctl/use.sh ini|resp <config-id> [--pfs] [--psk]
#   Options go to render.sh unchanged (see there). --psk needs the same secret on both peers.
# Optional charon timer override for one batch (env; sudo needs "sudo VAR=value use.sh ..."):
#   PQC_RETRANSMIT_TIMEOUT  seconds, charon.retransmit_timeout (strongSwan default 4.0)
#   PQC_RETRANSMIT_BASE     charon.retransmit_base (default 1.8)
#   PQC_RETRANSMIT_TRIES    charon.retransmit_tries (default 5)
# With none of them set, the override file is removed and charon runs on the defaults of
# provision/strongswan-lab.conf. charon reads strongswan.conf only at start, so when the
# override file changes (or goes away) this script restarts strongswan before loading.
# Call it on both peers with the same values.
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"
need_root

role="${1:-}"; id="${2:-}"
[ -n "$role" ] && [ -n "$id" ] || die "usage: $0 ini|resp <config-id> [--pfs] [--psk]"
pki="$LAB_STATE_DIR/pki"
[ -f "$pki/$role.cert.pem" ] || die "no lab PKI in $pki (run swanctl/gen-certs.sh)"

install -m 600 "$pki/$role.key.pem"  /etc/swanctl/private/pqc-lab.key.pem
install -m 644 "$pki/$role.cert.pem" /etc/swanctl/x509/pqc-lab.cert.pem
install -m 644 "$pki/ca.cert.pem"    /etc/swanctl/x509ca/pqc-lab-ca.cert.pem
# With --psk the active file holds the secret: create it readable by root only.
mask=022; case " $* " in *" --psk "*) mask=077 ;; esac
( umask "$mask"; "$LAB/swanctl/render.sh" "$@" > /etc/swanctl/conf.d/pqc-active.conf )

# Retransmission timers: a drop-in that exists only while one of the variables is set.
timers="/etc/strongswan.d/zz-pqc-retransmit.conf"
want=""
for v in TIMEOUT BASE TRIES; do
    name="PQC_RETRANSMIT_$v"; val="${!name:-}"
    [ -z "$val" ] && continue
    [[ "$val" =~ ^[0-9]+([.][0-9]+)?$ ]] || die "PQC_RETRANSMIT_$v must be a number, got '$val'"
    want="$want    retransmit_$(tr 'A-Z' 'a-z' <<<"$v") = $val
"
done
if [ -n "$want" ]; then
    want="# Written by swanctl/use.sh from PQC_RETRANSMIT_*; lab only. Removed by the next use.sh without them.
charon {
$want}
"
    if [ "$(cat "$timers" 2>/dev/null || true)" != "${want%$'\n'}" ]; then
        printf '%s' "$want" > "$timers"; chmod 644 "$timers"; restart=1
    fi
elif [ -e "$timers" ]; then
    rm -f "$timers"; restart=1
fi
if [ "${restart:-}" = 1 ]; then
    info "retransmission timers changed: restarting strongswan"
    systemctl restart strongswan
    for _ in $(seq 1 50); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.2; done
fi
swanctl --load-all
info "active: $(grep -m1 'proposals' /etc/swanctl/conf.d/pqc-active.conf | xargs)"
