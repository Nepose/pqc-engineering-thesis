#!/usr/bin/env bash
set -euo pipefail
if [ -z "${PQC_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
    PQC_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/libreswan/peers.env"
. "$LAB/lab.env"
. "$LAB/lib.sh"
. "$LAB/libreswan/versions.env"
INI=pqc-lsw-ini
RESP=pqc-lsw-resp

usage="usage: [LOSS=<%>] [MTU=<bytes>] [SETUP_TIMEOUT=<s>] [PQC_RETRANSMIT_TIMEOUT=<s>] $0 <config-id> [-s s1|s2|s3|s4] [-n <runs>] [-w <warm-up>] [-i <probe interval ms>] [<profile> ...]"
id="${1:-}"
[ -n "$id" ] && [ "${id#-}" = "$id" ] || die "$usage"
shift
runs=30 warmup=1 gap=1 settle=1 scen=s1 interval=10
while getopts "n:w:s:i:" opt; do
    case "$opt" in
        n) runs="$OPTARG" ;; w) warmup="$OPTARG" ;; s) scen="$OPTARG" ;; i) interval="$OPTARG" ;;
        *) die "$usage" ;;
    esac
done
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
case "$scen" in s1|s2|s3|s4) ;; *) die "scenario must be s1, s2, s3 or s4" ;; esac
setup_to="${SETUP_TIMEOUT:-30}"
down_to=5; [ "$setup_to" -le 30 ] || down_to="$setup_to"
LOSS="${LOSS:-}" MTU="${MTU:-}" retransmit="${PQC_RETRANSMIT_TIMEOUT:-}"
use_env=""; [ -z "$retransmit" ] || use_env="PQC_RETRANSMIT_TIMEOUT=$retransmit "
wan_env="PQC_INI_IP=$INI_IP PQC_RESP_IP=$RESP_IP "
[ -z "$LOSS" ] || wan_env="${wan_env}LOSS=$LOSS "
[ -z "$MTU" ] || wan_env="${wan_env}MTU=$MTU "
use_opts=""; [ "$scen" != s3 ] || use_opts=" --pfs"
probe=false; [ "$scen" = s1 ] || probe=true
probe_port=47100
ke="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id { print $2 }' "$LAB/swanctl/matrix.tsv")"
[ -n "$ke" ] || die "unknown configuration '$id'"
expect="$(ke_expect "$ke")"

"$LAB/libreswan/lsw.sh" net-check >/dev/null
others="$(limactl list --format '{{.Name}} {{.Status}}' | awk '$2 == "Running" && $1 !~ /^pqc-(lsw|wan)/ { print $1 }' | xargs)"
name="$id"
[ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$REPO/results/raw/libreswan/$scen/$name-$stamp"
mkdir -p "$out"

vm() { local vm_name="$1"; shift; limactl shell --workdir / "$vm_name" sudo bash -c "$*"; }
peer() { local vm_name="$1"; shift; vm "$vm_name" "python3 $LAB_VM_DIR/libreswan/peer.py $*"; }
stats() { peer "$1" stats || { sleep 2; peer "$1" stats; }; }
failed='{"ok": false, "error": "peer.py failed", "forced": true}'
teardown() {
    local t
    t="$(peer "$INI" terminate "$id" timeout=$down_to)" || t="$failed"
    if grep -q '"forced": true\|"error": "' <<<"$t" || ! grep -q '"ok": true' <<<"$1"; then
        peer "$INI" reset "$id" >/dev/null || true
        peer "$RESP" reset "$id" >/dev/null || true
    fi
    echo "$t"
}
host_now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
clock_offsets() {
    local v t h
    for v in "$INI" "$RESP" pqc-wan; do
        h="$(host_now)"; t="$(vm "$v" 'date +%s.%N')"
        printf '"%s": %s, ' "$v" "$(awk -v a="$t" -v b="$h" 'BEGIN { printf "%.3f", a - b }')"
    done | sed 's/, $//'
}

commit="$(git -C "$REPO" rev-parse --short HEAD)"
dirty=false
[ -z "$(git -C "$REPO" status --porcelain -- lab)" ] || { dirty=true; warn "uncommitted changes in lab/"; }

info "batch $name ($scen, Libreswan $LIBRESWAN_VERSION): $runs runs + $warmup warm-up -> ${out#"$REPO"/}"
"$LAB/libreswan/lsw.sh" clock > "$out/clock-set.txt"
clocks_start="{$(clock_offsets)}"
vm pqc-wan "${wan_env}$LAB_VM_DIR/profiles/apply.sh ${profiles[*]}" > "$out/profile.txt"
eval "$(vm pqc-wan "cat $LAB_STATE_DIR/wan-ifaces.env")"
cleanup() {
    vm pqc-wan "systemctl stop pqc-capture-left pqc-capture-right 2>/dev/null || true"
    vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan" >/dev/null || true
}
trap cleanup EXIT

vm "$RESP" "${use_env}$LAB_VM_DIR/libreswan/use.sh resp $id$use_opts" > "$out/use-resp.txt" 2>&1
vm "$INI" "${use_env}$LAB_VM_DIR/libreswan/use.sh ini $id$use_opts" > "$out/use-ini.txt" 2>&1
pluto_ini="$(vm "$INI" 'sha256sum $(readlink /proc/$(systemctl show -p MainPID --value ipsec)/exe) | cut -c1-16')"
pluto_resp="$(vm "$RESP" 'sha256sum $(readlink /proc/$(systemctl show -p MainPID --value ipsec)/exe) | cut -c1-16')"
[ "$pluto_ini" = "$pluto_resp" ] || die "the peers run different pluto binaries"
log_ini="$(vm "$INI" "wc -l < $LAB_LOG_DIR/pluto.log")"
log_resp="$(vm "$RESP" "wc -l < $LAB_LOG_DIR/pluto.log")"

filter="host $INI_IP and host $RESP_IP"
vm pqc-wan "
    for side in left right; do
        systemctl stop pqc-capture-\$side 2>/dev/null || true
        systemctl reset-failed pqc-capture-\$side 2>/dev/null || true
        rm -f /tmp/pqc-\$side.pcap
    done
    systemd-run --quiet --unit=pqc-capture-left  tcpdump -n -U --immediate-mode -i $WAN_LEFT_IF  -w /tmp/pqc-left.pcap  '$filter'
    systemd-run --quiet --unit=pqc-capture-right tcpdump -n -U --immediate-mode -i $WAN_RIGHT_IF -w /tmp/pqc-right.pcap '$filter'
    for i in \$(seq 50); do
        [ -s /tmp/pqc-left.pcap ] && [ -s /tmp/pqc-right.pcap ] && exit 0
        sleep 0.1
    done
    echo 'the captures did not start' >&2; exit 1"

: > "$out/client.jsonl"
total=$((warmup + runs))
for i in $(seq 1 "$total"); do
    wu="$([ "$i" -le "$warmup" ] && echo true || echo false)"
    if [ "$scen" = s1 ]; then
        r0="$(stats "$RESP")"
        c="$(peer "$INI" initiate "$id" timeout=$setup_to)" || c="$failed"
        r1="$(stats "$RESP")"
        t="$(teardown "$c")"
        printf '{"run": %d, "warmup": %s, "ini": %s, "resp_before": %s, "resp_after": %s, "terminate": %s}\n' \
            "$i" "$wu" "$c" "$r0" "$r1" "$t" >> "$out/client.jsonl"
    else
        c="$(peer "$INI" initiate "$id" timeout=$setup_to)" || c="$failed"
        k=null; pr=null
        if grep -q '"ok": true' <<<"$c"; then
            sleep "$settle"
            vm "$RESP" "ip netns exec lan env python3 $LAB_VM_DIR/measure/peer.py probe-recv $probe_port max_s=$((setup_to + 30))" \
                > "$out/.probe-recv.json" </dev/null &
            recv_pid=$!
            for _ in $(seq 50); do
                if vm "$RESP" "ip netns exec lan ss -uln | grep -q ':$probe_port '"; then break; fi
                sleep 0.1
            done
            r0="$(stats "$RESP")"
            k="$(peer "$INI" rekey "$id" "$scen" timeout=$setup_to probe=$RESP_LAN_HOST:$probe_port:$interval)" || k="$failed"
            r1="$(stats "$RESP")"
            wait "$recv_pid" || true
            pr="$(tail -n 1 "$out/.probe-recv.json")"; [ -n "$pr" ] || pr=null
            rm -f "$out/.probe-recv.json"
        else
            r0="$(stats "$RESP")"; r1="$r0"
        fi
        t="$(teardown "$c")"
        printf '{"run": %d, "warmup": %s, "ini": %s, "rekey": %s, "probe_recv": %s, "resp_before": %s, "resp_after": %s, "terminate": %s}\n' \
            "$i" "$wu" "$c" "$k" "$pr" "$r0" "$r1" "$t" >> "$out/client.jsonl"
    fi
    sleep "$gap"
done
clocks_end="{$(clock_offsets)}"

vm pqc-wan "systemctl stop pqc-capture-left pqc-capture-right"
for side in left right; do
    limactl cp "pqc-wan:/tmp/pqc-$side.pcap" "$out/$side.pcap"
    vm pqc-wan "python3 $LAB_VM_DIR/measure/pcap_stats.py /tmp/pqc-$side.pcap" > "$out/pcap-$side.jsonl"
    [ "$scen" = s1 ] || vm pqc-wan "python3 $LAB_VM_DIR/measure/rekey_wire.py /tmp/pqc-$side.pcap" > "$out/wire-$side.jsonl"
done
vm "$INI" "tail -n +$((log_ini + 1)) $LAB_LOG_DIR/pluto.log" > "$out/pluto-ini.log"
vm "$RESP" "tail -n +$((log_resp + 1)) $LAB_LOG_DIR/pluto.log" > "$out/pluto-resp.log"
packages='printf "kernel %s" "$(uname -r)"; dpkg-query -W -f=", \${Package} \${Version}" libc6'
versions="libreswan $LIBRESWAN_VERSION, nss $NSS_VERSION, nspr $NSPR_VERSION; ini: $(vm "$INI" "$packages"); resp: $(vm "$RESP" "$packages")"

cat > "$out/batch.json" <<JSON
{
  "implementation": "libreswan",
  "scenario": "$scen",
  "config": "$id",
  "ke": "$ke",
  "expected_ke": "$expect",
  "profiles": [$(printf '"%s",' "${profiles[@]}" | sed 's/,$//')],
  "loss_pct": ${LOSS:-0},
  "mtu": ${MTU:-1500},
  "auth": "cert",
  "build": "stock",
  "pluto_sha256": "$pluto_ini",
  "retransmit": {"timeout": "$retransmit", "base": "", "tries": ""},
  "probe": $probe,
  "probe_interval_ms": $interval,
  "settle_s": $settle,
  "setup_timeout_s": $setup_to,
  "teardown_timeout_s": $down_to,
  "runs": $runs,
  "warmup": $warmup,
  "gap_s": $gap,
  "daemon_mode": "default",
  "commit": "$commit",
  "lab_dirty": $dirty,
  "started": "$stamp",
  "daemon": "Libreswan $LIBRESWAN_VERSION",
  "other_vms_running": "$others",
  "clock_offset_s_start": $clocks_start,
  "clock_offset_s_end": $clocks_end,
  "versions": "$versions"
}
JSON

python3 "$LAB/measure/join.py" "$out" > "$out/summary.txt"
python3 - "$out" >> "$out/summary.txt" <<'PY'
import json, sys
out = sys.argv[1]
want = json.load(open(f"{out}/batch.json"))["expected_ke"].count("/KE")
runs = [json.loads(line) for line in open(f"{out}/client.jsonl")]
bad = [r["run"] for r in runs if r["terminate"].get("error") or r["terminate"].get("forced")]
print(f"tear-downs without an answer: {len(bad)}/{len(runs)}" + (f" (runs {bad})" if bad else ""))
wire = {r["ispi"]: r for r in map(json.loads, open(f"{out}/pcap-left.jsonl"))}
odd = [r["run"] for r in runs if r["ini"].get("ok")
       and wire.get(r["ini"].get("ispi"), {}).get("intermediate_exchanges") != want]
print(f"set-ups without exactly {want} IKE_INTERMEDIATE: {len(odd)}/{len(runs)}" + (f" (runs {odd})" if odd else ""))
PY
cat "$out/summary.txt"
