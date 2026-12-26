#!/usr/bin/env bash
# A measurement campaign of one scenario (S1 by default): several batches per configuration, interleaved.
# Run on the macOS host with nothing else running (no other VMs, no builds, no checks).
# Usage: [LOSS=<%>] [MTU=<bytes>] [AUTH=cert|psk] [BUILD=stock|fix] [PQC_FRAGMENT_SIZE=<bytes>]
#            lab/measure/campaign.sh [-r <rounds>] [-n <runs>]
#            [-s s1|s2|s3|s4|s5] [-i <probe interval ms>] [-c "<id> <id> ..."] [<profile> ...]
#   lab/measure/campaign.sh                        3 rounds x 8 configurations x 100 runs, LAN, S1
#   lab/measure/campaign.sh -c "c1 p768 h768" ltem
#   LOSS=5 lab/measure/campaign.sh -s s2 ltem      Child SA rekey over ltem with 5 % loss per direction
#   MTU=1200 lab/measure/campaign.sh ltem fragdrop MTU 1200 bottleneck
# LOSS (default 0) and MTU (default 1500) are passed to every batch.sh call, which hands
# them to profiles/apply.sh (see there). -s is passed to batch.sh as "-s <scenario>"
# (only when it is not s1, the scenario batch.sh has always run). -i goes to batch.sh as the
# ESP probe interval of the rekey scenarios (raise it on nbiot, or the probe fills the link).
# SETUP_TIMEOUT, PQC_RETRANSMIT_* and PQC_FRAGMENT_SIZE reach batch.sh through the environment;
# a retransmit timeout or fragment size is added to the name of the campaign list.
# PQC_FRAGMENT_SIZE is recorded in each batch.json as well (empty means the strongSwan default).
# Each round runs every configuration once (one batch.sh call), in an order rotated by one
# position per round, so that every configuration runs early, in the middle and late, and
# slow drift of the host does not line up with a configuration.
# The list of batches goes to results/raw/s1/campaign-<profiles>-<UTC>.tsv
# (round, position, configuration, scenario, loss, mtu, batch directory, exit code).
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

rounds=3 runs=100 scenario=s1 interval=""
configs="c1 c2 p512 p768 p1024 h512 h768 h1024"
while getopts "r:n:c:s:i:" opt; do
    case "$opt" in
        r) rounds="$OPTARG" ;; n) runs="$OPTARG" ;; c) configs="$OPTARG" ;; s) scenario="$OPTARG" ;; i) interval="$OPTARG" ;;
        *) sed -n '2,15p' "$0"; exit 1 ;;
    esac
done
LOSS="${LOSS:-0}" MTU="${MTU:-1500}"
case "$scenario" in s1|s2|s3|s4|s5|s6) ;; *) die "scenario must be s1..s6, got '$scenario'" ;; esac
case "$LOSS" in ''|*[!0-9.]*) die "LOSS must be a number (percent), got '$LOSS'" ;; esac
case "$MTU" in ''|*[!0-9]*) die "MTU must be an integer, got '$MTU'" ;; esac
PQC_FRAGMENT_SIZE="${PQC_FRAGMENT_SIZE:-}"
if [ -n "$PQC_FRAGMENT_SIZE" ]; then
    [[ "$PQC_FRAGMENT_SIZE" =~ ^[0-9]+$ ]] || die "PQC_FRAGMENT_SIZE must be an integer, got '$PQC_FRAGMENT_SIZE'"
    [ "$PQC_FRAGMENT_SIZE" -gt 0 ] || die "PQC_FRAGMENT_SIZE must be positive, got '$PQC_FRAGMENT_SIZE'"
fi
export LOSS MTU PQC_FRAGMENT_SIZE
sopt=(); case "$scenario" in s1|s6) ;; *) sopt=(-s "$scenario") ;; esac
runner="$LAB/measure/batch.sh"; [ "$scenario" != s6 ] || runner="$LAB/measure/dataplane.sh"
[ -z "$interval" ] || sopt+=(-i "$interval")
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
read -r -a ids <<<"$configs"

# Scripts must be committed, so that every batch records a commit that reproduces it.
git -C "$REPO" diff --quiet HEAD -- lab || die "lab/ has uncommitted changes; commit them first"
"$LAB/lima/lab.sh" clock >/dev/null
"$LAB/lima/lab.sh" sync >/dev/null

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
tag="$(IFS=-; echo "${profiles[*]}")"
[ "$LOSS" = 0 ] || tag="$tag-loss$LOSS"
[ "$MTU" = 1500 ] || tag="$tag-mtu$MTU"
[ -z "${PQC_RETRANSMIT_TIMEOUT:-}" ] || tag="$tag-rt$PQC_RETRANSMIT_TIMEOUT"
[ -z "$PQC_FRAGMENT_SIZE" ] || tag="$tag-frag$PQC_FRAGMENT_SIZE"
list="$REPO/results/raw/$scenario/campaign-$tag-$stamp.tsv"
mkdir -p "$(dirname "$list")"
printf 'round\tposition\tconfig\tscenario\tloss\tmtu\tbatch\texit\n' > "$list"
info "campaign: $rounds rounds x ${#ids[@]} configurations x $runs runs, profile ${profiles[*]}, scenario $scenario, loss $LOSS %, MTU $MTU, fragment_size ${PQC_FRAGMENT_SIZE:-default}, scripts $(git -C "$REPO" rev-parse --short HEAD)"

for ((r = 0; r < rounds; r++)); do
    for ((i = 0; i < ${#ids[@]}; i++)); do
        id="${ids[$(((i + r) % ${#ids[@]}))]}"
        info "round $((r + 1)), $((i + 1))/${#ids[@]}: $id"
        rc=0
        "$runner" "$id" -n "$runs" ${sopt[@]+"${sopt[@]}"} "${profiles[@]}" > /dev/null 2>&1 || rc=$?
        name="$id"; [ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"
        [ "${AUTH:-cert}" = cert ] || name="$name-$AUTH"
        [ "${BUILD:-stock}" = stock ] || name="$name-$BUILD"
        # batch.sh's output directory: the newest one of this name (the scenario decides the subfolder).
        batch="$(ls -td "$REPO/results/raw/$scenario/$name"-2*/ "$REPO/results/raw/"*/"$name"-2*/ 2>/dev/null | head -n1)"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((r + 1))" "$((i + 1))" "$id" "$scenario" "$LOSS" "$MTU" "$(basename "$batch")" "$rc" >> "$list"
        [ "$rc" = 0 ] || warn "$id: batch.sh exited with $rc"
        grep -m1 '^valid ' "$batch/summary.txt" 2>/dev/null || true
    done
done
info "campaign done: $list"
