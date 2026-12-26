#!/usr/bin/env bash
# Step L6: one measurement batch of scenario S1 (initial IKE SA + CHILD_SA set-up) or of a
# rekeying scenario S2-S5.
# Run on the macOS host, with lab/ synced into the VMs (lab/lima/lab.sh sync).
# Usage: [LOSS=<%>] [MTU=<bytes>] [AUTH=cert|psk] [BUILD=stock|fix] [PQC_RETRANSMIT_TIMEOUT|_BASE|_TRIES=<n>]
#        [PQC_FRAGMENT_SIZE=<bytes>]
#        lab/measure/batch.sh <config-id> [-s s1|s2|s3|s4|s5] [-n <runs>] [-w <warm-up runs>]
#                             [-g <gap s>] [-d quiet|lab] [-p on|off] [-i <probe interval ms>]
#                             [-S <settle s>] [-a cert|psk] [--dry-run] [<profile> ...]
#   lab/measure/batch.sh h768 -n 30
#   lab/measure/batch.sh p1024 -n 30 mtu1280
#   lab/measure/batch.sh h768 -s s3 -n 30           Child SA rekey with key exchange (CREATE_CHILD_SA + IKE_FOLLOWUP_KE)
#   LOSS=1 lab/measure/batch.sh c1 -s s2 ltem        loss reaches pqc-wan (apply.sh); MTU likewise
#   lab/measure/batch.sh h768 -s s4 --dry-run        print the steps, touch nothing
# Scenarios (the same mapping as lab/checks/rekey-check.sh):
#   s1  initial IKE SA + CHILD_SA set-up (default)
#   s2  Child SA rekey without a key exchange          vici rekey child
#   s3  Child SA rekey with a key exchange (PFS)       vici rekey child; both peers activated with use.sh --pfs
#   s4  IKE SA rekey (a key exchange is mandatory)     vici rekey ike
#   s5  reauthentication, a new IKE SA from scratch    vici rekey ike, reauth
# Output: results/raw/<scenario>/<id>[-<profiles>]-<UTC>/ (ignored by git):
#   batch.json   configuration, profile, daemon mode, commit of the scripts, versions, clocks
#   runs.jsonl   one record per run: client timing, CPU and memory of both daemons, the
#                negotiated proposal, and the pcap statistics of that IKE SA (pcap_stats.py);
#                s2-s5: one record per rekey (see join.py), wire-left/right.jsonl hold the
#                IKE messages with absolute times (rekey_wire.py)
#   left.pcap, right.pcap, charon-ini.log, charon-resp.log
# The summary at the end (medians over valid runs) is printed and saved as summary.txt.
#
# Per run: responder stats, "peer.py initiate" on pqc-ini, responder stats, terminate,
# then a gap. Daemons are restarted once per batch; the first <warm-up> runs are recorded
# but flagged and left out of the summary. A run is valid when the CHILD_SA is INSTALLED,
# the negotiated key exchange equals the configuration's, and the capture holds its
# complete set-up; invalid runs stay in runs.jsonl with the reason.
#
# Rekey scenarios (s2-s5), per run: the tunnel is established (not measured), then after a
# settle time the ESP probe starts (UDP every <interval> ms between the lan namespaces, through
# the tunnel), the rekey is triggered over VICI by "peer.py rekey" on pqc-ini and timed, the
# probe stops, and the SA is torn down. CPU and memory are charon's, per peer, around the rekey.
# The probe tests that rekeying does not noticeably degrade the service (3GPP NDS/IP profile
# (TS 33.210, Rel-20 draft)); it is on by default for s2-s5 (-p off to disable). It sends one
# packet per interval (default 10 ms, about 90 kbit/s on the wire): on a slower profile than
# ltem (nbiot) raise -i, or the probe fills the link.
#
# Environment: LOSS (% per direction) and MTU (bytes) go to profiles/apply.sh on pqc-wan.
# AUTH=psk (or -a psk) activates the PSK variant of the connection (use.sh --psk).
# PQC_RETRANSMIT_TIMEOUT/_BASE/_TRIES go to use.sh on both peers (charon retransmission timers).
# PQC_FRAGMENT_SIZE goes to use.sh on both peers (charon.fragment_size, in bytes).
# SETUP_TIMEOUT (s, default 30) bounds one set-up, one rekey and one tear-down over VICI; the
# probe receiver gives up 30 s after it. On nbiot-ce2 a hybrid set-up alone takes ~40 s, so
# raise it there (e.g. 180).
# BUILD=fix runs charon from /opt/strongswan-fix (swanctl/daemon.sh) on both peers for the
# batch; the peers go back to the stock build at the end.
# All of them are recorded in batch.json; unset, nothing changes against the S1 behaviour.
#
# Daemon mode "quiet" (default) adds /etc/strongswan.d/zzz-pqc-measure.conf on both peers
# for the batch: save-keys off and the file log reduced to IKE level 1, so that writing
# keys and debug lines does not land in the measured CPU time. "lab" keeps the L3-L5
# settings. The drop-in is removed and the daemons restarted at the end.
set -euo pipefail
# Keep macOS awake for the whole run: on 13-14 Dec 2026 the host slept inside two batches and
# the VM clocks fell hours behind. caffeinate -i holds an idle-sleep assertion until we exit.
if [ -z "${PQC_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
    PQC_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

dry=0; args=()
for a in "$@"; do if [ "$a" = --dry-run ]; then dry=1; else args+=("$a"); fi; done
set -- ${args[@]+"${args[@]}"}
id="${1:-}"
[ -n "$id" ] && [ "${id#-}" = "$id" ] || { sed -n '2,50p' "$0"; exit 1; }
shift
runs=30 warmup=1 gap=1 daemon=quiet scen=s1 probe="" interval=10 settle=1 auth="${AUTH:-cert}"
while getopts "n:w:g:d:s:p:i:S:a:" opt; do
    case "$opt" in
        n) runs="$OPTARG" ;; w) warmup="$OPTARG" ;; g) gap="$OPTARG" ;; d) daemon="$OPTARG" ;;
        s) scen="$OPTARG" ;; p) probe="$OPTARG" ;; i) interval="$OPTARG" ;; S) settle="$OPTARG" ;;
        a) auth="$OPTARG" ;;
        *) exit 1 ;;
    esac
done
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
case "$daemon" in quiet|lab) ;; *) die "daemon mode must be quiet or lab" ;; esac
case "$scen" in s1|s2|s3|s4|s5) ;; *) die "scenario must be s1, s2, s3, s4 or s5" ;; esac
case "$auth" in cert|psk) ;; *) die "authentication must be cert or psk" ;; esac
build="${BUILD:-stock}"
case "$build" in stock|fix) ;; *) die "BUILD must be stock or fix, got '$build'" ;; esac
# The ESP probe belongs to the rekey scenarios; on by default there.
if [ "$scen" = s1 ]; then
    [ "${probe:-off}" = off ] || die "the ESP probe needs a rekey scenario (s2-s5)"
    probe=off
else
    probe="${probe:-on}"
fi
case "$probe" in on|off) ;; *) die "-p must be on or off" ;; esac
case "$interval" in ''|*[!0-9.]*) die "-i must be a number (ms)" ;; esac
setup_to="${SETUP_TIMEOUT:-30}"
case "$setup_to" in ''|*[!0-9]*) die "SETUP_TIMEOUT must be an integer (s)" ;; esac
case "$settle" in ''|*[!0-9.]*) die "-S must be a number (s)" ;; esac
LOSS="${LOSS:-}" MTU="${MTU:-}"
case "$LOSS" in *[!0-9.]*) die "LOSS must be a number (percent), got '$LOSS'" ;; esac
case "$MTU" in *[!0-9]*) die "MTU must be an integer, got '$MTU'" ;; esac
if [ -n "${PQC_FRAGMENT_SIZE:-}" ]; then
    [[ "$PQC_FRAGMENT_SIZE" =~ ^[0-9]+$ ]] || die "PQC_FRAGMENT_SIZE must be an integer, got '$PQC_FRAGMENT_SIZE'"
    [ "$PQC_FRAGMENT_SIZE" -gt 0 ] || die "PQC_FRAGMENT_SIZE must be positive, got '$PQC_FRAGMENT_SIZE'"
fi
# The VM shell does not inherit the host's environment: pass what is set inline, so that an
# unset variable leaves apply.sh/use.sh on their own defaults.
wan_env=""
[ -z "$LOSS" ] || wan_env="LOSS=$LOSS "
[ -z "$MTU" ] || wan_env="${wan_env}MTU=$MTU "
peer_env=""
for v in TIMEOUT BASE TRIES; do
    n="PQC_RETRANSMIT_$v"
    [ -z "${!n:-}" ] || peer_env="$peer_env$n=${!n} "
done
[ -z "${PQC_FRAGMENT_SIZE:-}" ] || peer_env="${peer_env}PQC_FRAGMENT_SIZE=$PQC_FRAGMENT_SIZE "
use_opts=""
[ "$scen" != s3 ] || use_opts="$use_opts --pfs"
[ "$auth" != psk ] || use_opts="$use_opts --psk"
case "$scen" in
    s2) rekey_desc="vici rekey child ($id-lan), ESP proposal without key exchange" ;;
    s3) rekey_desc="vici rekey child ($id-lan), ESP proposal with the key exchange (use.sh --pfs)" ;;
    s4) rekey_desc="vici rekey ike ($id)" ;;
    s5) rekey_desc="vici rekey ike ($id) with reauth" ;;
esac
probe_port=47100
ke="$(awk -F'\t' -v id="$id" '$1 !~ /^#/ && $1 == id { print $2 }' "$LAB/swanctl/matrix.tsv")"
[ -n "$ke" ] || die "unknown configuration '$id' (see lab/swanctl/matrix.tsv)"
expect="$(ke_expect "$ke")"

if [ "$dry" = 1 ]; then
    echo "dry run: scenario $scen, configuration $id ($ke, expects $expect), profile ${profiles[*]}, $runs runs + $warmup warm-up"
    echo "  environment: ${wan_env:-LOSS/MTU not set (apply.sh defaults) }${peer_env:+; charon overrides: $peer_env}; authentication $auth; build $build; daemon mode $daemon"
    echo "per batch:"
    echo "  1. lab.sh clock; pqc-wan: ${wan_env}apply.sh ${profiles[*]}"
    echo "  2. both peers: [quiet drop-in] restart strongswan; ${peer_env}use.sh <role> $id${use_opts}"
    echo "  3. pqc-wan: start tcpdump left/right (host $INI_IP and host $RESP_IP)"
    echo "per run (x$((warmup + runs))):"
    if [ "$scen" = s1 ]; then
        echo "  a. pqc-resp: peer.py stats; pqc-ini: peer.py initiate $id $id-lan; pqc-resp: peer.py stats"
        echo "  b. pqc-ini: peer.py terminate $id; sleep $gap"
    else
        echo "  a. pqc-ini: peer.py initiate $id $id-lan            (tunnel up, not measured)"
        echo "  b. sleep $settle (settle)"
        [ "$probe" = off ] || echo "  c. pqc-resp: lan netns, peer.py probe-recv $probe_port (UDP, waits for the stream)"
        echo "  d. pqc-resp: peer.py stats"
        echo "  e. pqc-ini: peer.py rekey $id $id-lan $scen${probe:+$([ "$probe" = off ] || echo " probe=$RESP_LAN_HOST:$probe_port:$interval")}"
        echo "       = $rekey_desc"
        [ "$probe" = off ] || echo "       probe: UDP every $interval ms from the lan netns of pqc-ini to $RESP_LAN_HOST, 0.5 s before to 0.5 s after the rekey"
        echo "       waits for the VICI event, polls until one IKE SA and one INSTALLED Child SA with new SPIs are left"
        echo "  f. pqc-resp: peer.py stats; collect the probe receiver's record"
        echo "  g. pqc-ini: peer.py terminate $id; sleep $gap"
    fi
    echo "end: stop captures; pcap_stats.py${scen:+$([ "$scen" = s1 ] || echo " and rekey_wire.py")} on pqc-wan; join.py writes runs.jsonl and the summary"
    echo "output: results/raw/$scen/$id$([ "${profiles[*]}" = lan ] || echo "-$(IFS=-; echo "${profiles[*]}")")-<UTC>/"
    exit 0
fi

"$LAB/lima/lab.sh" net-check >/dev/null
others="$(limactl list --format '{{.Name}} {{.Status}}' | awk '$2 == "Running" && $1 !~ /^pqc-/ { print $1 }' | xargs)"
[ -z "$others" ] || warn "other VMs are running (measurement noise): $others"

name="$id"
[ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"
[ "$auth" = cert ] || name="$name-$auth"   # PSK control batches never share a name with certificate ones
[ "$build" = stock ] || name="$name-$build"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$REPO/results/raw/$scen/$name-$stamp"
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

info "batch $name ($scen): $runs runs + $warmup warm-up, daemon $daemon -> ${out#"$REPO"/}"
"$LAB/lima/lab.sh" clock > "$out/clock-set.txt"
clocks_start="{$(clock_offsets)}"
vm pqc-wan "${wan_env}$LAB_VM_DIR/profiles/apply.sh ${profiles[*]}" > "$out/profile.txt"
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
        # With overrides active, a call without them removes the timer/fragment drop-ins and restarts charon if needed.
        [ -z "$peer_env" ] || vm "pqc-$role" "$LAB_VM_DIR/swanctl/use.sh $role $id" >/dev/null 2>&1 || true
        [ "$build" = stock ] || vm "pqc-$role" "$LAB_VM_DIR/swanctl/daemon.sh stock" >/dev/null 2>&1 || true
        vm "pqc-$role" "rm -f /etc/strongswan.d/zzz-pqc-measure.conf && systemctl restart strongswan" || true
    done
    vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan" >/dev/null || true
}
trap cleanup EXIT

for role in resp ini; do
    if [ "$daemon" = quiet ]; then
        vm "pqc-$role" "cat > /etc/strongswan.d/zzz-pqc-measure.conf" <<<"$measure_conf"
    fi
    vm "pqc-$role" "$LAB_VM_DIR/swanctl/daemon.sh $build" >/dev/null
    vm "pqc-$role" "systemctl restart strongswan && ${peer_env}$LAB_VM_DIR/swanctl/use.sh $role $id${use_opts}" >/dev/null
done
charon_ini="$(vm pqc-ini "$LAB_VM_DIR/swanctl/daemon.sh status")"
charon_resp="$(vm pqc-resp "$LAB_VM_DIR/swanctl/daemon.sh status")"
for c in "$charon_ini" "$charon_resp"; do [ "${c%% *}" = "$build" ] || die "a peer runs '$c', wanted the $build build"; done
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
    wu="$([ "$i" -le "$warmup" ] && echo true || echo false)"
    if [ "$scen" = s1 ]; then
        r0="$(peer pqc-resp stats)"
        c="$(peer pqc-ini initiate "$id" "$id-lan" timeout=$setup_to)"
        r1="$(peer pqc-resp stats)"
        t="$(peer pqc-ini terminate "$id" timeout=$setup_to)"
        printf '{"run": %d, "warmup": %s, "ini": %s, "resp_before": %s, "resp_after": %s, "terminate": %s}\n' \
            "$i" "$wu" "$c" "$r0" "$r1" "$t" >> "$out/client.jsonl"
    else
        c="$(peer pqc-ini initiate "$id" "$id-lan" timeout=$setup_to)"
        k=null; pr=null; recv_pid=""
        if grep -q '"ok": true' <<<"$c"; then
            sleep "$settle"
            if [ "$probe" = on ]; then
                vm pqc-resp "ip netns exec lan env STRONGSWAN_VERSION=$STRONGSWAN_VERSION python3 $LAB_VM_DIR/measure/peer.py probe-recv $probe_port max_s=$((setup_to + 30))" \
                    > "$out/.probe-recv.json" </dev/null &
                recv_pid=$!
                for _ in $(seq 50); do
                    if vm pqc-resp "ip netns exec lan ss -uln | grep -q ':$probe_port '"; then break; fi
                    sleep 0.1
                done
            fi
            r0="$(peer pqc-resp stats)"
            k="$(peer pqc-ini rekey "$id" "$id-lan" "$scen" timeout=$setup_to${probe:+$([ "$probe" = on ] && echo " probe=$RESP_LAN_HOST:$probe_port:$interval")})"
            r1="$(peer pqc-resp stats)"
            if [ -n "$recv_pid" ]; then
                wait "$recv_pid" || true
                pr="$(tail -n 1 "$out/.probe-recv.json")"; [ -n "$pr" ] || pr=null
                rm -f "$out/.probe-recv.json"
            fi
        else
            r0="$(peer pqc-resp stats)"; r1="$r0"
        fi
        t="$(peer pqc-ini terminate "$id" timeout=$setup_to)"
        printf '{"run": %d, "warmup": %s, "ini": %s, "rekey": %s, "probe_recv": %s, "resp_before": %s, "resp_after": %s, "terminate": %s}\n' \
            "$i" "$wu" "$c" "$k" "$pr" "$r0" "$r1" "$t" >> "$out/client.jsonl"
    fi
    printf '\r  run %d/%d' "$i" "$total"
    sleep "$gap"
done
echo
clocks_end="{$(clock_offsets)}"

vm pqc-wan "systemctl stop pqc-capture-left pqc-capture-right"
for side in left right; do
    limactl cp "pqc-wan:/tmp/pqc-$side.pcap" "$out/$side.pcap"
    vm pqc-wan "python3 $LAB_VM_DIR/measure/pcap_stats.py /tmp/pqc-$side.pcap" > "$out/pcap-$side.jsonl"
    if [ "$scen" != s1 ]; then
        vm pqc-wan "python3 $LAB_VM_DIR/measure/rekey_wire.py /tmp/pqc-$side.pcap" > "$out/wire-$side.jsonl"
    fi
done
vm pqc-ini "tail -n +$((log_ini + 1)) $LAB_LOG_DIR/charon.log" > "$out/charon-ini.log"
vm pqc-resp "tail -n +$((log_resp + 1)) $LAB_LOG_DIR/charon.log" > "$out/charon-resp.log"

cat > "$out/batch.json" <<EOF
{
  "scenario": "$scen",
  "config": "$id",
  "ke": "$ke",
  "expected_ke": "$expect",
  "profiles": [$(printf '"%s",' "${profiles[@]}" | sed 's/,$//')],
  "loss_pct": ${LOSS:-0},
  "mtu": ${MTU:-1500},
  "fragment_size": "${PQC_FRAGMENT_SIZE:-}",
  "auth": "$auth",
  "build": "$build",
  "charon": {"ini": "$charon_ini", "resp": "$charon_resp"},
  "retransmit": {"timeout": "${PQC_RETRANSMIT_TIMEOUT:-}", "base": "${PQC_RETRANSMIT_BASE:-}", "tries": "${PQC_RETRANSMIT_TRIES:-}"},
  "probe": $([ "$probe" = on ] && echo true || echo false),
  "probe_interval_ms": $interval,
  "settle_s": $settle,
  "setup_timeout_s": $setup_to,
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
