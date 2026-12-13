#!/usr/bin/env bash
# Prints the swanctl connection for one configuration from swanctl/matrix.tsv.
# Usage: render.sh ini|resp <config-id> [--pfs] [--psk]
#   --pfs  key exchange in the ESP proposal too (Child SA rekey with KE, S3); use on both peers
#   --psk  pre-shared key authentication on both sides instead of certificates (the 3GPP NDS/IP
#          profile, TS 33.210 Rel-20 draft, requires PSK). Use on both peers. The shared secret is
#          never stored in git: it is read from the file in PQC_PSK_FILE, or else derived from the
#          lab CA key in $LAB_STATE_DIR/pki, which both peers have. LAB ONLY. The output then holds
#          a secret: the caller must keep it readable by root only (use.sh does).
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

# Constant across all configurations, so that only the key exchange varies.
IKE_BASE="aes256gcm16-prfsha384"
ESP_BASE="aes256gcm16"

role="${1:-}"; id="${2:-}"
[ -n "$role" ] && [ -n "$id" ] || die "usage: $0 ini|resp <config-id> [--pfs] [--psk]"
shift 2
pfs=""; psk=""
for opt in "$@"; do
    case "$opt" in
        "")    ;;  # an empty argument (an unset variable passed through) is ignored
        --pfs) pfs="--pfs" ;;
        --psk) psk="--psk" ;;
        *)     die "unknown option: $opt" ;;
    esac
done

row="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id' "$LAB/swanctl/matrix.tsv")"
[ -n "$row" ] || die "unknown configuration '$id' (see swanctl/matrix.tsv)"
ke="$(cut -f2 <<<"$row")"
note="$(cut -f3 <<<"$row")"

ike="$IKE_BASE-$ke"
esp="$ESP_BASE"
[ "$pfs" = "--pfs" ] && esp="$ESP_BASE-$ke" && note="$note, ESP with PFS"
[ "$psk" = "--psk" ] && note="$note, PSK authentication"

case "$role" in
    ini)  local_addr="$INI_IP";  remote_addr="$RESP_IP"; local_id="$INI_ID";  remote_id="$RESP_ID"
          local_ts="$INI_LAN";  remote_ts="$RESP_LAN" ;;
    resp) local_addr="$RESP_IP"; remote_addr="%any";     local_id="$RESP_ID"; remote_id="$INI_ID"
          local_ts="$RESP_LAN"; remote_ts="$INI_LAN" ;;
    *)    die "role must be ini or resp" ;;
esac

if [ -z "$psk" ]; then
    auth_local="auth = pubkey
            certs = pqc-lab.cert.pem"
    auth_remote="auth = pubkey"
    secrets=""
else
    if [ -n "${PQC_PSK_FILE:-}" ]; then
        [ -r "$PQC_PSK_FILE" ] || die "cannot read PQC_PSK_FILE=$PQC_PSK_FILE"
        secret="$(tr -d '\n' < "$PQC_PSK_FILE")"
    else
        ca_key="$LAB_STATE_DIR/pki/ca.key.pem"
        [ -r "$ca_key" ] || die "no lab PKI in $LAB_STATE_DIR/pki to derive the PSK from (run as root, or set PQC_PSK_FILE)"
        secret="$({ echo pqc-lab-psk; cat "$ca_key"; } | sha256sum | cut -d' ' -f1)"
    fi
    [ -n "$secret" ] || die "empty PSK"
    auth_local="auth = psk"
    auth_remote="auth = psk"
    secrets="
secrets {
    ike-$id {
        id-1 = $INI_ID
        id-2 = $RESP_ID
        secret = $secret
    }
}"
fi

sed -e "s|@ID@|$id|g" \
    -e "s|@ROLE_NOTE@|$role, $note|" \
    -e "s|@LOCAL_ADDR@|$local_addr|" \
    -e "s|@REMOTE_ADDR@|$remote_addr|" \
    -e "s|@IKE_PROPOSAL@|$ike|" \
    -e "s|@ESP_PROPOSAL@|$esp|" \
    -e "s|@LOCAL_ID@|$local_id|" \
    -e "s|@REMOTE_ID@|$remote_id|" \
    -e "s|@LOCAL_TS@|$local_ts|" \
    -e "s|@REMOTE_TS@|$remote_ts|" \
    -e "s|@AUTH_LOCAL@|${auth_local//$'\n'/\\$'\n'}|" \
    -e "s|@AUTH_REMOTE@|$auth_remote|" \
    "$LAB/swanctl/connection.conf.in"
[ -z "$secrets" ] || printf '%s\n' "$secrets"
