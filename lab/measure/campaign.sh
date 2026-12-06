#!/usr/bin/env bash
# A measurement campaign of scenario S1: several batches per configuration, interleaved.
# Run on the macOS host with nothing else running (no other VMs, no builds, no checks).
# Usage: lab/measure/campaign.sh [-r <rounds>] [-n <runs>] [-c "<id> <id> ..."] [<profile> ...]
#   lab/measure/campaign.sh                        3 rounds x 8 configurations x 100 runs, LAN
#   lab/measure/campaign.sh -c "c1 p768 h768" ltem
# Each round runs every configuration once (one batch.sh call), in an order rotated by one
# position per round, so that every configuration runs early, in the middle and late, and
# slow drift of the host does not line up with a configuration.
# The list of batches goes to results/raw/s1/campaign-<profiles>-<UTC>.tsv
# (round, position, configuration, batch directory, exit code).
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

rounds=3 runs=100
configs="c1 c2 p512 p768 p1024 h512 h768 h1024"
while getopts "r:n:c:" opt; do
    case "$opt" in
        r) rounds="$OPTARG" ;; n) runs="$OPTARG" ;; c) configs="$OPTARG" ;;
        *) sed -n '2,11p' "$0"; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
read -r -a ids <<<"$configs"

# Scripts must be committed, so that every batch records a commit that reproduces it.
git -C "$REPO" diff --quiet HEAD -- lab || die "lab/ has uncommitted changes; commit them first"
"$LAB/lima/lab.sh" clock >/dev/null
"$LAB/lima/lab.sh" sync >/dev/null

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
list="$REPO/results/raw/s1/campaign-$(IFS=-; echo "${profiles[*]}")-$stamp.tsv"
mkdir -p "$(dirname "$list")"
printf 'round\tposition\tconfig\tbatch\texit\n' > "$list"
info "campaign: $rounds rounds x ${#ids[@]} configurations x $runs runs, profile ${profiles[*]}, scripts $(git -C "$REPO" rev-parse --short HEAD)"

for ((r = 0; r < rounds; r++)); do
    for ((i = 0; i < ${#ids[@]}; i++)); do
        id="${ids[$(((i + r) % ${#ids[@]}))]}"
        info "round $((r + 1)), $((i + 1))/${#ids[@]}: $id"
        rc=0
        "$LAB/measure/batch.sh" "$id" -n "$runs" "${profiles[@]}" > /dev/null 2>&1 || rc=$?
        name="$id"; [ "${profiles[*]}" = lan ] || name="$id-$(IFS=-; echo "${profiles[*]}")"
        batch="$(ls -td "$REPO/results/raw/s1/$name"-2*/ 2>/dev/null | head -n1)"
        printf '%s\t%s\t%s\t%s\t%s\n' "$((r + 1))" "$((i + 1))" "$id" "$(basename "$batch")" "$rc" >> "$list"
        [ "$rc" = 0 ] || warn "$id: batch.sh exited with $rc"
        grep -m1 '^valid runs' "$batch/summary.txt" 2>/dev/null || true
    done
done
info "campaign done: $list"
