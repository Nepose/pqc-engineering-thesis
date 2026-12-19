#!/usr/bin/env bash
# Measurement M2: responder load under unauthenticated IKE_SA_INIT requests, stock vs fixed build.
# Run on the macOS host with nothing else running. LAN profile only.
# Usage: lab/measure/m2.sh [-r <rounds>] [-c "<id> ..."] [-R "<rate> ..."] [-t <s per step>] [--dry-run]
#   lab/measure/m2.sh                         3 rounds, default configurations and rates
#   lab/measure/m2.sh -r 1 -c "c1 p768" -R "250 1000" -t 5      a short check
#
# Per round, both builds (order alternating from round to round, as in M1), and per build
# every configuration (order rotated by one per round). Per configuration:
#   1. both peers run the build and the configuration (daemon.sh, use.sh);
#   2. one real set-up is captured on pqc-ini and its IKE_SA_INIT request extracted
#      (flood.py extract), so the replayed request is exactly what the configuration sends;
#   3. mode "raw": the responder runs without DoS protection (no cookies, no per-IP block,
#      half-open SAs time out after 5 s) and flood.py sends the request at each rate of -R
#      for -t seconds, each with a fresh SPI. Responder CPU (cgroup of strongswan.service)
#      and RSS are read before and after each step; between steps the half-open SAs drain;
#   4. mode "cookies": the responder runs strongSwan's default DoS protection and the
#      highest rate is sent once, to show what the cookie mechanism leaves of the load.
# Records go to results/raw/m2/m2-<UTC>/steps.jsonl (one line per step), with batch.json.
#
# The load comes from one source address. In cookies mode the per-address threshold
# (charon.cookie_threshold_ip, 3) therefore triggers first; a flood from spoofed addresses
# would meet the global threshold (charon.cookie_threshold, 30) instead. Both thresholds count
# half-open IKE SAs, so the effect on the responder is the same once either is reached.
#
# Raw mode is not a recommended configuration; it exposes the per-request cost that the
# cookie threshold (charon.cookie_threshold) is there to cap. Hybrids carry only their
# classical key exchange in IKE_SA_INIT, so their ML-KEM cost is not reached by this load;
# they stay in the matrix as that control.
set -euo pipefail
if [ -z "${PQC_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
    PQC_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

rounds=3 secs=15 drain=8 dry=0
configs="c1 c2 p768 p1024 h768 h768p"
rates="250 500 1000 2000 3000 4000"
while [ $# -gt 0 ]; do
    case "$1" in
        -r) rounds="$2"; shift 2 ;; -c) configs="$2"; shift 2 ;; -R) rates="$2"; shift 2 ;;
        -t) secs="$2"; shift 2 ;; --dry-run) dry=1; shift ;;
        *) sed -n '2,6p' "$0"; exit 1 ;;
    esac
done
read -r -a ids <<<"$configs"
read -r -a rate_list <<<"$rates"
max_rate="${rate_list[${#rate_list[@]}-1]}"

if [ "$dry" = 1 ]; then
    echo "dry run: $rounds rounds x 2 builds x ${#ids[@]} configurations (${ids[*]})"
    echo "  raw mode rates: ${rate_list[*]} /s, $secs s each, $drain s drain; cookies mode at $max_rate /s"
    n=$(( rounds * 2 * ${#ids[@]} )); per=$(( ${#rate_list[@]} * (secs + 2 + drain) + secs + 2 + drain + 40 ))
    echo "  about $(( n * per / 60 )) min"
    exit 0
fi

git -C "$REPO" diff --quiet HEAD -- lab || die "lab/ has uncommitted changes; commit them first"
"$LAB/lima/lab.sh" net-check >/dev/null
others="$(limactl list --format '{{.Name}} {{.Status}}' | awk '$2 == "Running" && $1 !~ /^pqc-/ { print $1 }' | xargs)"
[ -z "$others" ] || warn "other VMs are running (measurement noise): $others"
"$LAB/lima/lab.sh" clock >/dev/null
"$LAB/lima/lab.sh" sync >/dev/null

vm() { local vm_name="$1"; shift; limactl shell --workdir / "$vm_name" sudo bash -c "$*"; }
peer() { local vm_name="$1"; shift; vm "$vm_name" "STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py $*"; }
flood() { vm pqc-ini "python3 $LAB_VM_DIR/measure/flood.py $*"; }

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$REPO/results/raw/m2/m2-$stamp"
mkdir -p "$out"
commit="$(git -C "$REPO" rev-parse --short HEAD)"

quiet='charon { plugins { save-keys { load = no } } }
charon-systemd {
    journal { default = -1 }
    filelog { pqc-lab { default = -1 } }
}'
raw='# Written by lab/measure/m2.sh (raw mode); removed at its end. Lab only.
charon {
    dos_protection = no
    cookie_threshold = 1000000
    cookie_threshold_ip = 1000000
    block_threshold = 1000000
    init_limit_half_open = 0
    half_open_timeout = 5
}'
cookies='# Written by lab/measure/m2.sh (cookies mode); removed at its end. Lab only.
charon {
    half_open_timeout = 5
}'

cleanup() {
    vm pqc-ini "systemctl stop pqc-m2-capture 2>/dev/null || true; rm -f /tmp/m2-init.pcap /tmp/m2-init.bin"
    for role in resp ini; do
        vm "pqc-$role" "rm -f /etc/strongswan.d/zzz-pqc-measure.conf /etc/strongswan.d/zzz-pqc-m2.conf; $LAB_VM_DIR/swanctl/daemon.sh stock >/dev/null; systemctl restart strongswan" || true
    done
}
trap cleanup EXIT

vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan" > "$out/profile.txt"
for role in resp ini; do vm "pqc-$role" "cat > /etc/strongswan.d/zzz-pqc-measure.conf" <<<"$quiet"; done
ini_if="$(vm pqc-ini "ip -o route get $RESP_IP | sed -n 's/.* dev \([^ ]*\).*/\1/p'")"
resp_cpus="$(vm pqc-resp nproc)"

resp_mode() {  # resp_mode raw|cookies
    local conf; [ "$1" = raw ] && conf="$raw" || conf="$cookies"
    # A wedged charon can leave swanctl clients behind; kill them before the restart.
    vm pqc-resp "pkill -x swanctl 2>/dev/null || true; cat > /etc/strongswan.d/zzz-pqc-m2.conf && systemctl restart strongswan && for i in \$(seq 50); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.2; done && $LAB_VM_DIR/swanctl/use.sh resp $id >/dev/null" <<<"$conf"
}
resp_stats() {  # charon CPU/memory as one JSON line; empty on a wedged charon
    vm pqc-resp "timeout 20 env STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py stats"
}
half_open() { vm pqc-resp "timeout 10 swanctl --stats | sed -n 's/.*IKE_SAs: *\([0-9]*\) total, *\([0-9]*\) half-open.*/\1 \2/p'"; }
# After a step, wait until the responder has no IKE SA left (half-open ones time out after 5 s),
# so a backlog of a saturated step never spills into the next one. A charon that stops answering
# --stats is wedged (it spins CPU and drops all responses); restart it instead of waiting it out.
drain_wait() {  # drain_wait <mode>
    local i n
    sleep "$drain"
    for i in $(seq 12); do
        n="$(half_open)"
        if [ -z "$n" ]; then
            warn "$id: --stats not answering after a flood step (wedged charon); restarting the responder"
            echo "$(date -u +%FT%TZ) round-step $id mode=$1 wedge-restart" >> "$out/restarts.log"
            resp_mode "$1"
            return 0
        fi
        [ "${n%% *}" = 0 ] && return 0
        sleep 5
    done
    warn "$id: the responder still holds IKE SAs ($n) after the drain"
}

step() {  # step <round> <build> <mode> <rate>
    local r0 r1 f ho t0 t1
    t0="$(perl -MTime::HiRes=time -e 'printf "%.3f", time')"
    r0="$(resp_stats)"
    f="$(flood run /tmp/m2-init.bin "$RESP_IP" "$4" "$secs")"
    r1="$(resp_stats)"
    t1="$(perl -MTime::HiRes=time -e 'printf "%.3f", time')"
    ho="$(half_open)"
    if [ -z "$r0" ] || [ -z "$r1" ]; then
        # A wedged charon answers no VICI stats; record the step without CPU/RSS.
        warn "$id: charon stats unavailable during the step; recorded without CPU/RSS"
        printf '{"round": %s, "build": "%s", "config": "%s", "mode": "%s", "flood": %s, "resp_before": null, "resp_after": null, "resp_sas_total_halfopen": "%s", "resp_cpus": %s, "stats_wall_s": %s, "note": "charon stats unavailable (wedged)"}\n' \
            "$1" "$2" "$id" "$3" "$f" "$ho" "$resp_cpus" "$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", b - a }')" >> "$out/steps.jsonl"
    else
    printf '{"round": %s, "build": "%s", "config": "%s", "mode": "%s", "flood": %s, "resp_before": %s, "resp_after": %s, "resp_sas_total_halfopen": "%s", "resp_cpus": %s, "stats_wall_s": %s}\n' \
        "$1" "$2" "$id" "$3" "$f" "$r0" "$r1" "$ho" "$resp_cpus" "$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", b - a }')" >> "$out/steps.jsonl"
    python3 - "$f" "$r0" "$r1" "$(awk -v a="$t0" -v b="$t1" 'BEGIN { print b - a }')" "$resp_cpus" <<'PY'
import json, sys
f, a, b = (json.loads(x) for x in sys.argv[1:4]); secs, cpus = float(sys.argv[4]), int(sys.argv[5])
cpu = (b["cpu_usec"] - a["cpu_usec"]) / 1e6
print(f"    {f['target_rate']:>6.0f}/s sent {f['sent_rate']:>7.1f}/s  responses {f['response_rate']:>7.1f}/s"
      f"  cookies {f['cookie']:>6}  resp CPU {100 * cpu / secs / cpus:5.1f} %  RSS {b['rss_kb']} KiB")
PY
    fi
    drain_wait "$3"
}

info "M2: $rounds rounds x 2 builds x ${#ids[@]} configurations, rates ${rate_list[*]}, ${secs}s per step -> ${out#"$REPO"/}"
for ((r = 0; r < rounds; r++)); do
    builds=(stock fix); [ $((r % 2)) = 1 ] && builds=(fix stock)
    for build in "${builds[@]}"; do
        for ((i = 0; i < ${#ids[@]}; i++)); do
            id="${ids[$(((i + r) % ${#ids[@]}))]}"
            info "round $((r + 1)), $build, $id"
            for role in resp ini; do
                vm "pqc-$role" "rm -f /etc/strongswan.d/zzz-pqc-m2.conf; $LAB_VM_DIR/swanctl/daemon.sh $build >/dev/null; systemctl restart strongswan && for i in \$(seq 50); do swanctl --stats >/dev/null 2>&1 && break; sleep 0.2; done; $LAB_VM_DIR/swanctl/use.sh $role $id >/dev/null"
            done
            # One real set-up, captured on pqc-ini; its IKE_SA_INIT request is what flood.py replays.
            vm pqc-ini "rm -f /tmp/m2-init.pcap; systemctl reset-failed pqc-m2-capture 2>/dev/null || true; systemd-run --quiet --unit=pqc-m2-capture tcpdump -n -U --immediate-mode -i $ini_if -w /tmp/m2-init.pcap 'dst host $RESP_IP'; for i in \$(seq 50); do [ -s /tmp/m2-init.pcap ] && break; sleep 0.1; done; sleep 0.5"
            c="$(peer pqc-ini initiate "$id" "$id-lan")"
            peer pqc-ini terminate "$id" >/dev/null
            vm pqc-ini "sleep 1; systemctl stop pqc-m2-capture"
            grep -q '"ok": true' <<<"$c" || die "$id: the reference set-up failed: $c"
            flood extract /tmp/m2-init.pcap /tmp/m2-init.bin > /dev/null || { vm pqc-ini "tcpdump -n -r /tmp/m2-init.pcap | head -5" >&2; die "$id: no IKE_SA_INIT request captured"; }
            charon_resp="$(vm pqc-resp "$LAB_VM_DIR/swanctl/daemon.sh status")"
            [ "${charon_resp%% *}" = "$build" ] || die "pqc-resp runs '$charon_resp', wanted $build"
            echo "$build $charon_resp" >> "$out/charon-builds.txt"

            resp_mode raw
            for rate in "${rate_list[@]}"; do step "$((r + 1))" "$build" raw "$rate"; done
            resp_mode cookies
            step "$((r + 1))" "$build" cookies "$max_rate"
        done
    done
done

cat > "$out/batch.json" <<EOF
{
  "measurement": "M2",
  "configs": [$(printf '"%s",' "${ids[@]}" | sed 's/,$//')],
  "rates": [$(IFS=,; echo "${rate_list[*]}")],
  "seconds_per_step": $secs,
  "drain_s": $drain,
  "rounds": $rounds,
  "resp_cpus": $resp_cpus,
  "profile": "lan",
  "commit": "$commit",
  "charon_resp": $(sort -u "$out/charon-builds.txt" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().splitlines()))'),
  "versions": $(print_versions 2>/dev/null | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'),
  "started": "$stamp",
  "ended": "$(date -u +%Y%m%dT%H%M%SZ)"
}
EOF
info "M2 done: ${out#"$REPO"/}"
