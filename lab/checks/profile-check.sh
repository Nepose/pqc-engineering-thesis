#!/usr/bin/env bash
# Step L7: does every network profile on pqc-wan deliver what it is configured to?
# Run on the macOS host after `lab.sh net`. strongSwan is not needed (no tunnel is up).
# Usage: lab/checks/profile-check.sh [--quick]
# Writes the report to results/l7/profile-check-<UTC timestamp>.txt. Exit code 0 = all PASS.
# The measured values are the ones chapter 5 reports for each profile.
#
#   rtt   pings from pqc-ini to pqc-resp at 0.2 s intervals: median RTT within 2 % of
#         2 x delay + 2 x serialisation of the 98-byte frame at the profile's rate
#   rate  iperf3 UDP at twice the configured rate, received rate within 5 % of it
#   loss  pings at a fixed interval with LOSS=1 and LOSS=5: round-trip loss close to
#         1 - (1 - p)^2, the loss applied in each direction
#   mtu   with mtu1280, a 1280-byte DF packet passes and a 1281-byte one triggers
#         "fragmentation needed" with mtu 1280
#   frag  with fragdrop, fragmented pings get no reply, unfragmented ones do, and the
#         nftables counter on pqc-wan has counted the dropped fragments
# --quick: fewer pings and shorter iperf3 runs (for trying the script out, not for the report).
set -euo pipefail
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$LAB/.." && pwd)"
. "$LAB/lab.env"
. "$LAB/lib.sh"

quick=0
[ "${1:-}" = "--quick" ] && quick=1

mkdir -p "$REPO/results/l7"
"$LAB/lima/lab.sh" net-check >/dev/null

report="$REPO/results/l7/profile-check-$(date -u +%Y%m%dT%H%M%SZ).txt"
[ "$quick" = 0 ] || report="$(mktemp -t profile-check-quick)"
exec > >(tee "$report") 2>&1

vm() { local name="$1"; shift; limactl shell --workdir / "$name" sudo bash -c "$*"; }
apply() { vm pqc-wan "LOSS=${LOSS:-0} $LAB_VM_DIR/profiles/apply.sh $*" >/dev/null; }

failed=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failed=1; }
within() { awk -v x="$1" -v want="$2" -v tol="$3" 'BEGIN { d = x - want; if (d < 0) d = -d; exit !(x != "n/a" && d <= want * tol) }'; }

# min, median, p95, max and count of the "time=" values in ping output (stdin).
rtt_stats() {
    awk -F'time=' '/time=/ { split($2, t, " "); print t[1] }' | sort -n | awk '
        { v[NR] = $1 }
        END {
            if (NR == 0) { print "n/a n/a n/a n/a 0"; exit }
            i = int(NR * 0.95); if (i < 1) i = 1
            print v[1], v[int((NR + 1) / 2)], v[i], v[NR], NR
        }'
}

print_versions
echo "profile check, $(date -u +%FT%TZ)$( [ "$quick" = 1 ] && echo ', QUICK (not for the thesis)')"
echo "host: $(sysctl -n machdep.cpu.brand_string), lima $(limactl --version | awk '{print $3}')"
echo "path: pqc-ini $INI_IP -> pqc-wan -> pqc-resp $RESP_IP; impairment on both egress interfaces of pqc-wan"
echo "netem on pqc-wan: $(vm pqc-wan "$LAB_VM_DIR/profiles/apply.sh lan >/dev/null; grep -o 'nohlt' /proc/cmdline || echo 'idle polling OFF'")"
echo

# profile  one-way delay [ms]  rate [bit/s, 0 = none]  pings  ping interval [s]
profiles=(
    "lan       0    0       200  0.2"
    "ltem      50   1000000 200  0.2"
    "nbiot     750  60000   60   1"
    "mtu1280   0    0       200  0.2"
)
[ "$quick" = 0 ] || profiles=("lan 0 0 20 0.2" "ltem 50 1000000 20 0.2" "nbiot 750 60000 10 1")

echo "== rtt (98-byte frames: 84-byte ICMP echo + 14-byte Ethernet header)"
printf '%-9s %9s %9s %9s %9s %9s %7s\n' profile expected min median p95 max replies
for row in "${profiles[@]}"; do
    read -r p delay rate n gap <<<"$row"
    want="$(awk -v d="$delay" -v r="$rate" 'BEGIN { s = (r > 0) ? 98 * 8 / r * 1000 : 0; printf "%.2f", 2 * d + 2 * s }')"
    apply "$p"
    read -r mn med p95 mx got <<<"$(vm pqc-ini "ping -n -i $gap -c $n $RESP_IP" | rtt_stats || true)"
    printf '%-9s %9s %9s %9s %9s %9s %7s\n' "$p" "$want" "$mn" "$med" "$p95" "$mx" "$got/$n"
    if [ "$delay" = 0 ]; then
        # No delay configured: the LAN baseline, only checked against the 1 ms bound of L0.
        if within "$med" 0.5 1; then pass "$p: median RTT $med ms"; else fail "$p: median RTT $med ms (> 1 ms)"; fi
    elif within "$med" "$want" 0.02; then pass "$p: median RTT $med ms, configured $want ms"
    else fail "$p: median RTT $med ms, configured $want ms (off by more than 2 %)"; fi
done
apply lan

echo "== rate (iperf3 UDP, received rate at pqc-resp)"
for row in "ltem 1000000 1000" "nbiot 60000 500"; do
    read -r p rate len <<<"$row"
    secs=20; [ "$p" = nbiot ] && secs=40; [ "$quick" = 0 ] || secs=5
    apply "$p"
    vm pqc-resp "iperf3 -s -1 -D -B $RESP_IP"
    sleep 1
    got="$(vm pqc-ini "iperf3 -c $RESP_IP -u -b $((rate * 2)) -l $len -t $secs -J" \
        | python3 -c 'import json,sys; e = json.load(sys.stdin)["end"]["sum_received"]; print(round(e["bits_per_second"]), round(e["lost_percent"], 1))' || echo "n/a n/a")"
    read -r bps lost <<<"$got"
    # sum_received is the rate at the receiver over the time until the queue in pqc-wan has
    # drained, i.e. the bottleneck rate. It counts UDP payload only; the bottleneck carries payload + 28 B
    # (IP + UDP) + 14 B (Ethernet) per datagram.
    wire="$(awk -v b="$bps" -v l="$len" 'BEGIN { if (b == "n/a") print "n/a"; else printf "%.0f", b * (l + 42) / l }')"
    echo "$p: configured $rate bit/s, received $bps bit/s payload = $wire bit/s on the wire ($lost % dropped at the queue)"
    if within "$wire" "$rate" 0.05; then pass "$p: rate $wire bit/s"; else fail "$p: rate $wire bit/s, configured $rate"; fi
done
apply lan

echo "== loss (round trip, so the expected loss is 1 - (1 - p)^2)"
for row in "ltem 1 1000 0.02" "ltem 5 1000 0.02" "nbiot 1 300 0.2" "nbiot 5 300 0.2"; do
    read -r p pct n gap <<<"$row"
    [ "$quick" = 0 ] || n=50
    LOSS="$pct" apply "$p"
    got="$(vm pqc-ini "ping -n -q -i $gap -c $n -W 5 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
    read -r want lost lo hi <<<"$(awk -v p="$pct" -v n="$n" -v got="$got" 'BEGIN {
        q = 1 - (1 - p / 100) ^ 2; se = sqrt(q * (1 - q) / n)
        printf "%.2f %.2f %.2f %.2f", 100 * q, 100 * (n - got) / n, 100 * (q - 3 * se), 100 * (q + 3 * se) }')"
    echo "$p LOSS=$pct %: $got/$n replies, round-trip loss $lost %, expected $want % (3-sigma band $lo .. $hi %)"
    if awk -v x="$lost" -v lo="$lo" -v hi="$hi" 'BEGIN { exit !(x >= lo && x <= hi) }'; then pass "$p loss $pct %"
    else fail "$p loss $pct %: $lost % outside $lo .. $hi %"; fi
done
LOSS=0 apply lan

echo "== mtu"
apply mtu1280
vm pqc-ini "ip route flush cache"
ok="$(vm pqc-ini "ping -n -M do -s 1252 -c 3 -W 1 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
out="$(vm pqc-ini "ping -n -M do -s 1253 -c 3 -W 1 $RESP_IP" 2>&1 || true)"
apply lan
vm pqc-ini "ip route flush cache"
if [ "$ok" -ge 3 ]; then pass "mtu1280: 1280-byte DF packets pass ($ok/3)"; else fail "mtu1280: 1280-byte DF packets: $ok/3 replies"; fi
if grep -Eq 'mtu ?= ?1280' <<<"$out"; then pass "mtu1280: 1281 bytes trigger fragmentation needed, mtu 1280"
else fail "mtu1280: no fragmentation needed for 1281 bytes"; echo "$out"; fi

echo "== frag"
apply fragdrop
frag="$(vm pqc-ini "ping -n -M dont -s 3000 -i 0.2 -c 10 -W 1 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
small="$(vm pqc-ini "ping -n -i 0.2 -c 10 -W 1 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
dropped="$(vm pqc-wan "nft list table inet pqclab" | awk '/counter/ { for (i = 1; i <= NF; i++) if ($i == "packets") print $(i + 1) }')"
apply lan
echo "fragmented pings $frag/10 replies, unfragmented $small/10, fragments dropped by pqc-wan: ${dropped:-0}"
if [ "$frag" = 0 ] && [ "$small" -ge 10 ] && [ "${dropped:-0}" -ge 30 ]; then pass "fragdrop drops fragments only"
else fail "fragdrop: $frag/10 fragmented, $small/10 unfragmented replies, ${dropped:-0} fragments counted"; fi

echo
if [ "$failed" -eq 0 ]; then echo "RESULT: all checks passed"; else echo "RESULT: some checks failed"; fi
echo "report: $report"
exit "$failed"
