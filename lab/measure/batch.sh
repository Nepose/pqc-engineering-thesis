#!/usr/bin/env bash
# Step L6: one measurement batch of scenario S1 (initial IKE SA + CHILD_SA set-up).
# Run on the macOS host, with lab/ synced into the VMs (lab/lima/lab.sh sync).
# Usage: lab/measure/batch.sh <config-id> [-n <runs>] [-w <warm-up runs>] [-g <gap s>]
#                             [-d quiet|lab] [<profile> ...]
#   lab/measure/batch.sh h768 -n 30
#   lab/measure/batch.sh p1024 -n 30 mtu1280
# Output: results/raw/s1/<id>[-<profiles>]-<UTC>/ (ignored by git):
#   batch.json   configuration, profile, daemon mode, commit of the scripts, versions, clocks
#   runs.jsonl   one record per run: client timing, CPU and memory of both daemons, the
#                negotiated proposal, and the pcap statistics of that IKE SA (pcap_stats.py)
#   left.pcap, right.pcap, charon-ini.log, charon-resp.log
# The summary at the end (medians over valid runs) is printed and saved as summary.txt.
#
# Per run: responder stats, "peer.py initiate" on pqc-ini, responder stats, terminate,
# then a gap. Daemons are restarted once per batch; the first <warm-up> runs are recorded
# but flagged and left out of the summary. A run is valid when the CHILD_SA is INSTALLED,
# the negotiated key exchange equals the configuration's, and the capture holds its
# complete set-up; invalid runs stay in runs.jsonl with the reason.
#
# Daemon mode "quiet" (default) adds /etc/strongswan.d/zzz-pqc-measure.conf on both peers
# for the batch: save-keys off and the file log reduced to IKE level 1, so that writing
# keys and debug lines does not land in the measured CPU time. "lab" keeps the L3-L5
# settings. The drop-in is removed and the daemons restarted at the end.
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

id="${1:-}"
[ -n "$id" ] && [ "${id#-}" = "$id" ] || { sed -n '2,25p' "$0"; exit 1; }
shift
runs=30 warmup=1 gap=1 daemon=quiet
while getopts "n:w:g:d:" opt; do
    case "$opt" in
        n) runs="$OPTARG" ;; w) warmup="$OPTARG" ;; g) gap="$OPTARG" ;; d) daemon="$OPTARG" ;;
        *) exit 1 ;;
    esac
done
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
case "$daemon" in quiet|lab) ;; *) die "daemon mode must be quiet or lab" ;; esac
ke="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id { print $2 }' "$LAB/swanctl/matrix.tsv")"
[ -n "$ke" ] || die "unknown configuration '$id' (see lab/swanctl/matrix.tsv)"
expect="$(sed -E -e 's/-ke([1-7])_/\/KE\1_/g' -e 's/x25519/CURVE_25519/g' \
                 -e 's/ecp256/ECP_256/g' -e 's/mlkem([0-9]+)/ML_KEM_\1/g' <<<"$ke")"

"$LAB/lima/lab.sh" net-check >/dev/null
others="$(limactl list --format '{{.Name}} {{.Status}}' | awk '$2 == "Running" && $1 !~ /^pqc-/ { print $1 }' | xargs)"
[ -z "$others" ] || warn "other VMs are running (measurement noise): $others"

name="$id"
[ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$REPO/results/raw/s1/$name-$stamp"
mkdir -p "$out"

vm() { local vm_name="$1"; shift; limactl shell --workdir / "$vm_name" sudo bash -c "$*"; }
peer() { local vm_name="$1"; shift; vm "$vm_name" "STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py $*"; }
host_now() { perl -MTime::HiRes=time -e 'printf "%.3f", time'; }
# Offset of each peer's clock from the host's, in seconds (ssh latency included, ~10 ms).
clock_offsets() {
    local v t h
    for v in pqc-ini pqc-resp pqc-wan; do
        h="$(host_now)"; t="$(vm "$v" 'date +%s.%N')"
        printf '"%s": %s, ' "$v" "$(awk -v a="$t" -v b="$h" 'BEGIN { printf "%.3f", a - b }')"
    done | sed 's/, $//'
}

# Record the commit, and warn when lab/ differs from it.
commit="$(git -C "$REPO" rev-parse --short HEAD)"
dirty=false
git -C "$REPO" diff --quiet HEAD -- lab || { dirty=true; warn "uncommitted changes in lab/: the batch is not reproducible from $commit"; }

info "batch $name: $runs runs + $warmup warm-up, daemon $daemon -> ${out#"$REPO"/}"
"$LAB/lima/lab.sh" clock > "$out/clock-set.txt"
clocks_start="{$(clock_offsets)}"
vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh ${profiles[*]}" > "$out/profile.txt"
eval "$(vm pqc-wan "cat $LAB_STATE_DIR/wan-ifaces.env")"

measure_conf='# Written by lab/measure/batch.sh for one batch; removed at its end.
charon { plugins { save-keys { load = no } } }
charon-systemd {
    journal { default = 0 }
    filelog { pqc-lab { default = 0
                        ike = 1 } }
}'
cleanup() {
    vm pqc-wan "systemctl stop pqc-capture-left pqc-capture-right 2>/dev/null || true"
    for role in resp ini; do
        vm "pqc-$role" "rm -f /etc/strongswan.d/zzz-pqc-measure.conf && systemctl restart strongswan" || true
    done
    vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan" >/dev/null || true
}
trap cleanup EXIT

for role in resp ini; do
    if [ "$daemon" = quiet ]; then
        vm "pqc-$role" "cat > /etc/strongswan.d/zzz-pqc-measure.conf" <<<"$measure_conf"
    fi
    vm "pqc-$role" "systemctl restart strongswan && $LAB_VM_DIR/swanctl/use.sh $role $id" >/dev/null
done
log_ini="$(vm pqc-ini "wc -l < $LAB_LOG_DIR/charon.log")"
log_resp="$(vm pqc-resp "wc -l < $LAB_LOG_DIR/charon.log")"
daemon_ini="$(vm pqc-ini 'swanctl --version')"

# Captures as in tunnel-check.sh: transient units, --immediate-mode, both sides.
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
    r0="$(peer pqc-resp stats)"
    c="$(peer pqc-ini initiate "$id" "$id-lan")"
    r1="$(peer pqc-resp stats)"
    peer pqc-ini terminate "$id" >/dev/null
    printf '{"run": %d, "warmup": %s, "ini": %s, "resp_before": %s, "resp_after": %s}\n' \
        "$i" "$([ "$i" -le "$warmup" ] && echo true || echo false)" "$c" "$r0" "$r1" >> "$out/client.jsonl"
    printf '\r  run %d/%d' "$i" "$total"
    sleep "$gap"
done
echo
clocks_end="{$(clock_offsets)}"

vm pqc-wan "systemctl stop pqc-capture-left pqc-capture-right"
for side in left right; do
    limactl cp "pqc-wan:/tmp/pqc-$side.pcap" "$out/$side.pcap"
    vm pqc-wan "python3 $LAB_VM_DIR/measure/pcap_stats.py /tmp/pqc-$side.pcap" > "$out/pcap-$side.jsonl"
done
vm pqc-ini "tail -n +$((log_ini + 1)) $LAB_LOG_DIR/charon.log" > "$out/charon-ini.log"
vm pqc-resp "tail -n +$((log_resp + 1)) $LAB_LOG_DIR/charon.log" > "$out/charon-resp.log"

cat > "$out/batch.json" <<EOF
{
  "scenario": "s1",
  "config": "$id",
  "ke": "$ke",
  "expected_ke": "$expect",
  "profiles": [$(printf '"%s",' "${profiles[@]}" | sed 's/,$//')],
  "runs": $runs,
  "warmup": $warmup,
  "gap_s": $gap,
  "daemon_mode": "$daemon",
  "commit": "$commit",
  "lab_dirty": $dirty,
  "started": "$stamp",
  "daemon": "$daemon_ini",
  "other_vms_running": "$others",
  "clock_offset_s_start": $clocks_start,
  "clock_offset_s_end": $clocks_end,
  "versions": $(print_versions 2>/dev/null | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')
}
EOF

python3 "$LAB/measure/join.py" "$out" | tee "$out/summary.txt"
