#!/usr/bin/env bash
set -euo pipefail
if [ -z "${PQC_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
    PQC_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

usage() {
    cat <<'EOF'
Scenario S6, data plane control: one tunnel of a configuration, then repeated pings and
iperf3 TCP runs between the lan namespaces through it.
Usage: lab/measure/dataplane.sh <config-id> [-n <repetitions>] [-w <warm-up repetitions>]
                                [-t <iperf3 seconds>] [-c <pings>] [-i <ping interval s>]
                                [--dry-run] [<profile> ...]
  lab/measure/dataplane.sh h768 -n 10
Output: results/raw/s6/<id>[-<profiles>]-<UTC>/ with batch.json, runs.jsonl, summary.txt.
A repetition is valid when the tunnel carries the negotiated key exchange of the
configuration, iperf3 completes, at least one ping returns, and the initiator's outbound
ESP byte counter grows by at least the bytes iperf3 sent.
EOF
}

dry=0; args=()
for a in "$@"; do if [ "$a" = --dry-run ]; then dry=1; else args+=("$a"); fi; done
set -- ${args[@]+"${args[@]}"}
id="${1:-}"
[ -n "$id" ] && [ "${id#-}" = "$id" ] || { usage; exit 1; }
shift
reps=10 warmup=1 secs=10 pings=50 pint=0.2
while getopts "n:w:t:c:i:" opt; do
    case "$opt" in
        n) reps="$OPTARG" ;; w) warmup="$OPTARG" ;; t) secs="$OPTARG" ;;
        c) pings="$OPTARG" ;; i) pint="$OPTARG" ;;
        *) usage; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
for v in "$reps" "$warmup" "$secs" "$pings"; do
    case "$v" in ''|*[!0-9]*) die "-n, -w, -t and -c take integers" ;; esac
done
case "$pint" in ''|*[!0-9.]*) die "-i must be a number (s)" ;; esac
ke="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id { print $2 }' "$LAB/swanctl/matrix.tsv")"
[ -n "$ke" ] || die "unknown configuration '$id' (see lab/swanctl/matrix.tsv)"
expect="$(ke_expect "$ke")"
name="$id"
[ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"

if [ "$dry" = 1 ]; then
    echo "dry run: S6, configuration $id ($ke, expects $expect), profile ${profiles[*]}"
    echo "  per batch: lab.sh clock; apply.sh ${profiles[*]}; quiet drop-in, restart both daemons, use.sh <role> $id"
    echo "             iperf3 server in the lan netns of pqc-resp; one tunnel set up with peer.py initiate"
    echo "  per repetition (x$((warmup + reps))): ping -c $pings -i $pint, then iperf3 -t $secs -O 1 -J, ESP byte counter before and after"
    echo "  output: results/raw/s6/$name-<UTC>/"
    exit 0
fi

"$LAB/lima/lab.sh" net-check >/dev/null
others="$(limactl list --format '{{.Name}} {{.Status}}' | awk '$2 == "Running" && $1 !~ /^pqc-/ { print $1 }' | xargs)"
[ -z "$others" ] || warn "other VMs are running (measurement noise): $others"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$REPO/results/raw/s6/$name-$stamp"
mkdir -p "$out"

vm() { local vm_name="$1"; shift; limactl shell --workdir / "$vm_name" sudo bash -c "$*"; }
peer() { local vm_name="$1"; shift; vm "$vm_name" "STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py $*"; }
esp_out() {
    vm pqc-ini "swanctl --list-sas --ike $id" |
        awk '$1 == "out" && $4 == "bytes," { gsub(",", "", $3); s += $3 } END { print s + 0 }'
}

commit="$(git -C "$REPO" rev-parse --short HEAD)"
dirty=false
git -C "$REPO" diff --quiet HEAD -- lab || { dirty=true; warn "uncommitted changes in lab/: the batch is not reproducible from $commit"; }

info "batch $name (s6): $reps repetitions + $warmup warm-up -> ${out#"$REPO"/}"
"$LAB/lima/lab.sh" clock > "$out/clock-set.txt"
vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh ${profiles[*]}" > "$out/profile.txt"

measure_conf='charon { plugins { save-keys { load = no } } }
charon-systemd {
    journal { default = 0 }
    filelog { pqc-lab { default = 0
                        ike = 1 } }
}'
cleanup() {
    vm pqc-resp "pkill -x iperf3 || true" || true
    vm pqc-ini "STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py terminate $id" >/dev/null 2>&1 || true
    for role in resp ini; do
        vm "pqc-$role" "rm -f /etc/strongswan.d/zzz-pqc-measure.conf && systemctl restart strongswan" || true
    done
    vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan" >/dev/null || true
}
trap cleanup EXIT

for role in resp ini; do
    vm "pqc-$role" "cat > /etc/strongswan.d/zzz-pqc-measure.conf" <<<"$measure_conf"
    vm "pqc-$role" "$LAB_VM_DIR/swanctl/daemon.sh stock" >/dev/null
    vm "pqc-$role" "systemctl restart strongswan && $LAB_VM_DIR/swanctl/use.sh $role $id" >/dev/null
done
charon_ini="$(vm pqc-ini "$LAB_VM_DIR/swanctl/daemon.sh status")"
charon_resp="$(vm pqc-resp "$LAB_VM_DIR/swanctl/daemon.sh status")"
daemon_ini="$(vm pqc-ini 'swanctl --version')"
vm pqc-resp "pkill -x iperf3 || true; ip netns exec lan iperf3 -s -D -I /run/pqc-iperf3.pid; sleep 0.5"

init="$(peer pqc-ini initiate "$id" "$id-lan" timeout=30)"
printf '%s\n' "$init" > "$out/initiate.json"
python3 - "$expect" "$init" <<'EOF' || die "the tunnel is not up with the expected key exchange"
import json, sys
want, rec = sys.argv[1], json.loads(sys.argv[2])
p = rec.get("proposal", {})
got = "/".join([p.get("dh-group", "")] + [f"KE{i}_{p[f'ake{i}']}" for i in range(1, 8) if f"ake{i}" in p])
sys.exit(0 if rec.get("ok") and got == want else 1)
EOF

: > "$out/runs.jsonl"
total=$((warmup + reps))
for i in $(seq 1 "$total"); do
    wu="$([ "$i" -le "$warmup" ] && echo true || echo false)"
    b0="$(esp_out)"
    pout="$(vm pqc-ini "ip netns exec lan ping -n -c $pings -i $pint -W 2 $RESP_LAN_HOST" 2>&1 || true)"
    iout="$(vm pqc-ini "ip netns exec lan iperf3 -c $RESP_LAN_HOST -t $secs -O 1 -J --connect-timeout 3000" 2>&1 || true)"
    b1="$(esp_out)"
    python3 - "$i" "$wu" "$b0" "$b1" "$pout" "$iout" >> "$out/runs.jsonl" <<'EOF'
import json, re, sys
run, wu, b0, b1, pout, iout = sys.argv[1:7]
rtts = [float(x) for x in re.findall(r"time=([0-9.]+) ms", pout)]
m = re.search(r"(\d+) packets transmitted, (\d+) received", pout)
rec = {"run": int(run), "warmup": wu == "true", "ping_sent": int(m.group(1)) if m else None,
       "ping_received": int(m.group(2)) if m else 0, "rtt_ms": rtts,
       "esp_out_bytes": int(b1) - int(b0), "error": None}
try:
    ij = json.loads(iout)
    if "error" in ij:
        rec["error"] = "iperf3: " + ij["error"]
    else:
        s, r = ij["end"]["sum_sent"], ij["end"]["sum_received"]
        rec.update({"sent_bytes": s["bytes"], "sent_bps": s["bits_per_second"],
                    "received_bps": r["bits_per_second"], "retransmits": s.get("retransmits"),
                    "seconds": r["seconds"]})
except (ValueError, KeyError) as e:
    rec["error"] = f"iperf3 output not readable: {e}"
if rec["error"] is None and rec["ping_received"] == 0:
    rec["error"] = "no ping reply"
if rec["error"] is None and rec["esp_out_bytes"] < rec.get("sent_bytes", 0):
    rec["error"] = "ESP counter grew less than iperf3 sent"
rec["valid"] = rec["error"] is None
print(json.dumps(rec, sort_keys=True))
EOF
    printf '\r  repetition %d/%d' "$i" "$total"
done
echo

term="$(peer pqc-ini terminate "$id" timeout=30)"
cat > "$out/batch.json" <<EOF
{
  "scenario": "s6",
  "config": "$id",
  "ke": "$ke",
  "expected_ke": "$expect",
  "profiles": [$(printf '"%s",' "${profiles[@]}" | sed 's/,$//')],
  "build": "stock",
  "charon": {"ini": "$charon_ini", "resp": "$charon_resp"},
  "runs": $reps,
  "warmup": $warmup,
  "iperf3_seconds": $secs,
  "iperf3_omit_seconds": 1,
  "pings": $pings,
  "ping_interval_s": $pint,
  "daemon_mode": "quiet",
  "commit": "$commit",
  "lab_dirty": $dirty,
  "started": "$stamp",
  "daemon": "$daemon_ini",
  "other_vms_running": "$others",
  "initiate": $init,
  "terminate": $term,
  "versions": $(print_versions 2>/dev/null | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')
}
EOF

python3 - "$out" <<'EOF' | tee "$out/summary.txt"
import json, statistics, sys
from pathlib import Path
d = Path(sys.argv[1])
batch = json.loads((d / "batch.json").read_text())
recs = [json.loads(l) for l in (d / "runs.jsonl").read_text().splitlines() if l.strip()]
meas = [r for r in recs if not r["warmup"]]
ok = [r for r in meas if r["valid"]]
def q(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))] if xs else float("nan")
tput = [r["received_bps"] / 1e6 for r in ok]
rtt = [x for r in ok for x in r["rtt_ms"]]
lost = sum((r["ping_sent"] or 0) - r["ping_received"] for r in ok)
print(f"batch {d.name}: s6 {batch['config']} ({batch['expected_ke']}), profile {'-'.join(batch['profiles'])}")
print(f"valid repetitions {len(ok)}/{len(meas)} (warm-up excluded)")
for r in meas:
    if not r["valid"]:
        print(f"  invalid run {r['run']}: {r['error']}")
if ok:
    print(f"TCP throughput [Mbit/s]: median {statistics.median(tput):.0f}, p5 {q(tput, .05):.0f}, p95 {q(tput, .95):.0f}, retransmits median {statistics.median(r['retransmits'] or 0 for r in ok):.0f}")
    print(f"ping RTT [ms]: median {statistics.median(rtt):.3f}, p5 {q(rtt, .05):.3f}, p95 {q(rtt, .95):.3f}, n {len(rtt)}, lost {lost}")
EOF
