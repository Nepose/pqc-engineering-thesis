#!/usr/bin/env bash
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/libreswan/peers.env"
. "$LAB/lab.env"
. "$LAB/lib.sh"

role="${1:-}"; id="${2:-}"; pfs="${3:-}"
case "$role" in ini|resp) ;; *) die "usage: $0 ini|resp <config-id> [--pfs]" ;; esac
case "$pfs" in ""|--pfs) ;; *) die "unknown option: $pfs" ;; esac
ke="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id { print $2 }' "$LAB/swanctl/matrix.tsv")"
[ -n "$ke" ] || die "unknown configuration '$id' (see swanctl/matrix.tsv)"

algs="$(sed -E -e 's/x25519/dh31/g' -e 's/ecp256/dh19/g' -e 's/ecp384/dh20/g' \
               -e 's/mlkem([0-9]+)/ml_kem_\1/g' -e 's/-ke([1-7])_/;addke\1=/g' <<<"$ke")"
ike="aes_gcm256-sha2_384;ke=$algs"
esp="aes_gcm256"; keep="no"
if [ "$pfs" = --pfs ]; then esp="aes_gcm256;$algs"; keep="yes"; fi
if [ "$role" = ini ]; then own="$INI_IP"; side=left; gw="$INI_LAN_GW"
else own="$RESP_IP"; side=right; gw="$RESP_LAN_GW"; fi

cat <<CONF
config setup
    logfile=$LAB_LOG_DIR/pluto.log
    logappend=yes
    logtime=yes
    plutodebug=none
    listen=$own
    uniqueids=yes

conn $id
    keyexchange=ikev2
    auto=ignore
    left=$INI_IP
    leftid=@$INI_ID
    leftsubnet=$INI_LAN
    leftnexthop=$WAN_LEFT_IP
    right=$RESP_IP
    rightid=@$RESP_ID
    rightsubnet=$RESP_LAN
    rightnexthop=$WAN_RIGHT_IP
    ${side}cert=pqc-$role
    ${side}sourceip=$gw
    leftsendcert=always
    rightsendcert=always
    authby=ecdsa-sha2_256
    ike=$ike
    esp=$esp
    pfs=$keep
    esn=no
    fragmentation=yes
    ikelifetime=24h
    salifetime=24h
CONF
[ -z "${PQC_RETRANSMIT_TIMEOUT:-}" ] || echo "    retransmit-interval=$((PQC_RETRANSMIT_TIMEOUT * 1000))"
