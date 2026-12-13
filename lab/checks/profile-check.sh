#!/usr/bin/env bash
# Step L7: does every network profile on pqc-wan deliver what it is configured to?
# Run on the macOS host after `lab.sh net`. strongSwan is not needed (no tunnel is up).
# Usage: lab/checks/profile-check.sh [--quick]
# Writes the report to results/l7/profile-check-<UTC timestamp>.txt. Exit code 0 = all PASS.
# The measured values are the ones chapter 5 reports for each profile.
#
#   rtt   pings from pqc-ini to pqc-resp at 0.2 s intervals: median RTT within 2 % of
#         2 x delay + 2 x serialisation of the 98-byte frame at the profile's rate
#   rate  iperf3 UDP above the configured rate (ltem 200 %, nbiot 125 %), median received rate per
#         second at the server (first 3 s skipped) within 5 % of it
#   loss  pings at a fixed interval with LOSS=1 and LOSS=5: round-trip loss close to
#         1 - (1 - p)^2, the loss applied in each direction
#   mtu   with mtu1280 and with MTU=1400/1280/1200/1100 (alone and on top of ltem and
#         fragdrop), a DF packet of exactly that size passes and one byte more triggers
#         "fragmentation needed" with that mtu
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
apply() { vm pqc-wan "LOSS=${LOSS:-0} MTU=${MTU:-1500} $LAB_VM_DIR/profiles/apply.sh $*" >/dev/null; }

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
# nbiot: RTT 2.64 s, 22 kbit/s (ista 2019, Matz 2020); nbiot-ce2: RTT 8.54 s (ista 2019, CE2).
# The interval is longer than the RTT so that pings do not queue behind each other.
profiles=(
    "lan       0    0       200  0.2"
    "ltem      50   1000000 200  0.2"
    "nbiot     1320 22000   40   3"
    "nbiot-ce2 4270 22000   20   9"
    "mtu1280   0    0       200  0.2"
)
[ "$quick" = 0 ] || profiles=("lan 0 0 20 0.2" "ltem 50 1000000 20 0.2" "nbiot 1320 22000 8 3" "nbiot-ce2 4270 22000 4 9")

echo "== rtt (98-byte frames: 84-byte ICMP echo + 14-byte Ethernet header)"
printf '%-9s %9s %9s %9s %9s %9s %7s\n' profile expected min median p95 max replies
for row in "${profiles[@]}"; do
    read -r p delay rate n gap <<<"$row"
    want="$(awk -v d="$delay" -v r="$rate" 'BEGIN { s = (r > 0) ? 98 * 8 / r * 1000 : 0; printf "%.2f", 2 * d + 2 * s }')"
    apply "$p"
    read -r mn med p95 mx got <<<"$(vm pqc-ini "ping -n -i $gap -W 30 -c $n $RESP_IP" | rtt_stats || true)"
    printf '%-9s %9s %9s %9s %9s %9s %7s\n' "$p" "$want" "$mn" "$med" "$p95" "$mx" "$got/$n"
    if [ "$delay" = 0 ]; then
        # No delay configured: the LAN baseline, only checked against the 1 ms bound of L0.
        if within "$med" 0.5 1; then pass "$p: median RTT $med ms"; else fail "$p: median RTT $med ms (> 1 ms)"; fi
    elif within "$med" "$want" 0.02; then pass "$p: median RTT $med ms, configured $want ms"
    else fail "$p: median RTT $med ms, configured $want ms (off by more than 2 %)"; fi
done
apply lan

echo "== rate (iperf3 UDP, received rate at pqc-resp)"
# profile, rate [bit/s], datagram [B], seconds, offered load [% of the rate].
# nbiot is offered only 125 %: at 200 % for 40 s the queue held 45 s of traffic, and the
# iperf3 client closed the control connection before the server could report (13 Dec 2026).
for row in "ltem 1000000 1000 20 200" "nbiot 22000 500 30 125"; do
    read -r p rate len secs load <<<"$row"
    [ "$quick" = 0 ] || secs=5
    apply "$p"
    vm pqc-resp "iperf3 -s -1 -D -B $RESP_IP"
    sleep 1
    # The median of the server's one-second intervals, skipping the first three: the average
    # over the whole test includes the seconds before the first datagram has crossed the
    # delay (1.32 s one way on nbiot) and came out 4-6 % low on nbiot (13 Dec 2026).
    got="$(vm pqc-ini "iperf3 -c $RESP_IP -u -b $((rate * load / 100)) -l $len -t $secs -J --get-server-output" \
        | python3 -c '
import json, re, statistics, sys
e = json.load(sys.stdin)
unit = {"": 1, "K": 1e3, "M": 1e6, "G": 1e9}
rates = [float(v) * unit[u] for v, u in re.findall(r"sec\s+[\d.]+ \w?Bytes\s+([\d.]+) (\w?)bits/sec", e["server_output_text"])]
print(round(statistics.median(rates[3:])), round(e["end"]["sum_received"]["lost_percent"], 1))' || echo "n/a n/a")"
    read -r bps lost <<<"$got"
    # The server's rate counts UDP payload only; the bottleneck carries payload + 28 B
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

echo "== mtu (profile mtu1280 and the MTU= parameter, alone and combined)"
# mtu_case <label> <MTU value or ""> <profile> ...: a DF ping of exactly <mtu> bytes must pass
# and one byte more must trigger "fragmentation needed" with that mtu. The ICMP payload is
# mtu - 28 (20 B IP header + 8 B ICMP header).
mtu_case() {
    local label="$1" m="$2" ok out
    shift 2
    MTU="${m:-1500}" apply "$@"
    vm pqc-ini "ip route flush cache"
    ok="$(vm pqc-ini "ping -n -M do -s $((m - 28)) -c 3 -W 2 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
    out="$(vm pqc-ini "ping -n -M do -s $((m - 27)) -c 3 -W 2 $RESP_IP" 2>&1 || true)"
    MTU=1500 apply lan
    vm pqc-ini "ip route flush cache"
    if [ "${ok:-0}" -ge 3 ]; then pass "$label: $m-byte DF packets pass ($ok/3)"; else fail "$label: $m-byte DF packets: ${ok:-0}/3 replies"; fi
    if grep -Eq "mtu ?= ?$m" <<<"$out"; then pass "$label: $((m + 1)) bytes trigger fragmentation needed, mtu $m"
    else fail "$label: no fragmentation needed for $((m + 1)) bytes"; echo "$out"; fi
}
mtu_case mtu1280 1280 mtu1280
for m in 1400 1280 1200 1100; do mtu_case "MTU=$m" "$m" lan; done
mtu_case "ltem MTU=1200" 1200 ltem
mtu_case "fragdrop MTU=1100" 1100 fragdrop
# MTU=1500 is the default: a 1500-byte DF packet passes.
MTU=1500 apply lan
mtu1500="$(vm pqc-ini "ping -n -M do -s 1472 -c 3 -W 2 $RESP_IP || true" | awk -F', ' '/received/ { split($2, r, " "); print r[1] }')"
if [ "${mtu1500:-0}" -ge 3 ]; then pass "MTU=1500: 1500-byte DF packets pass ($mtu1500/3)"; else fail "MTU=1500: 1500-byte DF packets: ${mtu1500:-0}/3 replies"; fi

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
