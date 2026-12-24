#!/usr/bin/env bash
set -euo pipefail
if [ -z "${PQC_CAFFEINATED:-}" ] && command -v caffeinate >/dev/null 2>&1; then
    PQC_CAFFEINATED=1 exec caffeinate -i "$0" "$@"
fi
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lib.sh"

rounds=3 runs=100 scenario=s1 interval=10 configs="c1 c2 p768 p1024 h768 h768p h1024"
while getopts "r:n:c:s:i:" opt; do
    case "$opt" in
        r) rounds="$OPTARG" ;; n) runs="$OPTARG" ;; c) configs="$OPTARG" ;; s) scenario="$OPTARG" ;; i) interval="$OPTARG" ;;
        *) die "usage: [LOSS=<%>] [MTU=<bytes>] $0 [-r <rounds>] [-n <runs>] [-s s1|s2|s3|s4] [-i <ms>] [-c \"<id> ...\"] [<profile> ...]" ;;
    esac
done
shift $((OPTIND - 1))
export LOSS="${LOSS:-0}" MTU="${MTU:-1500}"
profiles=("$@")
[ "${#profiles[@]}" -gt 0 ] || profiles=(lan)
read -r -a ids <<<"$configs"

[ -z "$(git -C "$REPO" status --porcelain -- lab)" ] || die "lab/ has uncommitted changes; commit them first"
"$LAB/libreswan/lsw.sh" sync >/dev/null
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
tag="$(IFS=-; echo "${profiles[*]}")"
[ "$LOSS" = 0 ] || tag="$tag-loss$LOSS"
[ "$MTU" = 1500 ] || tag="$tag-mtu$MTU"
[ -z "${PQC_RETRANSMIT_TIMEOUT:-}" ] || tag="$tag-rt$PQC_RETRANSMIT_TIMEOUT"
dir="$REPO/results/raw/libreswan/$scenario"
list="$dir/campaign-$tag-$stamp.tsv"
mkdir -p "$dir"
printf 'round\tposition\tconfig\tscenario\tloss\tmtu\tbatch\texit\n' > "$list"
info "campaign: $rounds rounds x ${#ids[@]} configurations x $runs runs, ${profiles[*]}, $scenario, loss $LOSS %, MTU $MTU, scripts $(git -C "$REPO" rev-parse --short HEAD)"

for ((r = 0; r < rounds; r++)); do
    for ((i = 0; i < ${#ids[@]}; i++)); do
        id="${ids[$(((i + r) % ${#ids[@]}))]}"
        rc=0
        "$LAB/libreswan/batch.sh" "$id" -n "$runs" -s "$scenario" -i "$interval" "${profiles[@]}" > "$dir/.last-batch.log" 2>&1 || rc=$?
        batch="$(sed -n 's/^==> batch .* -> //p' "$dir/.last-batch.log" | head -n1)"
        [ -n "$batch" ] || batch="none"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$((r + 1))" "$((i + 1))" "$id" "$scenario" "$LOSS" "$MTU" "$(basename "$batch")" "$rc" >> "$list"
        [ "$rc" = 0 ] || warn "$id: batch.sh exited with $rc: $(tail -n 2 "$dir/.last-batch.log" | tr '\n' ' ')"
        info "round $((r + 1)), $((i + 1))/${#ids[@]}: $id: $(grep -m1 '^valid ' "$REPO/$batch/summary.txt" 2>/dev/null || echo 'no summary'); $(grep '^tear-downs\|^set-ups' "$REPO/$batch/summary.txt" 2>/dev/null | xargs || true)"
    done
done
info "campaign done: $list"
