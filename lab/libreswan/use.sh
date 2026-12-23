#!/usr/bin/env bash
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/libreswan/peers.env"
. "$LAB/lab.env"
. "$LAB/lib.sh"
. "$LAB/libreswan/versions.env"
need_root

role="${1:-}"; id="${2:-}"
[ -n "$role" ] && [ -n "$id" ] || die "usage: $0 ini|resp <config-id> [--pfs]"
pki="$LAB_STATE_DIR/pki"
db="sql:/var/lib/ipsec/nss"
certutil="$NSS_PREFIX/bin/certutil"
[ -f "$pki/$role.cert.pem" ] || die "no lab PKI in $pki"

if ! "$certutil" -L -d "$db" -n "pqc-$role" >/dev/null 2>&1; then
    systemctl stop ipsec
    rm -rf /var/lib/ipsec/nss
    install -d -m 700 /var/lib/ipsec/nss
    "$certutil" -N -d "$db" --empty-password
    "$certutil" -A -d "$db" -n pqc-ca -t CT,, -a -i "$pki/ca.cert.pem"
    p12="$(mktemp)"
    openssl pkcs12 -export -in "$pki/$role.cert.pem" -inkey "$pki/$role.key.pem" \
        -name "pqc-$role" -out "$p12" -passout pass:lab
    "$NSS_PREFIX/bin/pk12util" -i "$p12" -d "$db" -W lab -K ""
    rm -f "$p12"
fi

umask 077
"$LAB/libreswan/render.sh" "$@" > /etc/ipsec.conf
: > /etc/ipsec.secrets
systemctl reset-failed ipsec 2>/dev/null || true
systemctl restart ipsec
ipsec add "$id"
info "active: $(grep -m1 ' ike=' /etc/ipsec.conf | xargs), $(grep -m1 ' esp=' /etc/ipsec.conf | xargs)"
