#!/usr/bin/env python3
"""Joins a batch's client records with its pcap statistics and prints a summary (step L6).

  join.py <batch dir>      writes <batch dir>/runs.jsonl, prints the summary

Runs on the host; standard library only. The join key is the initiator SPI, which the
client reads from VICI and pcap_stats.py reads from the IKE header.
"""
import json
import statistics
import sys
from pathlib import Path


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def negotiated(proposal):
    parts = [proposal.get("dh-group", "")]
    for i in range(1, 8):
        if f"ake{i}" in proposal:
            parts.append(f"KE{i}_{proposal[f'ake{i}']}")
    return "/".join(parts)


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    batch_dir = Path(argv[0])
    batch = json.loads((batch_dir / "batch.json").read_text())
    pcaps = {side: {r["ispi"]: r for r in load(batch_dir / f"pcap-{side}.jsonl")}
             for side in ("left", "right")}

    records = []
    for c in load(batch_dir / "client.jsonl"):
        ini = c["ini"]
        rec = {"run": c["run"], "warmup": c["warmup"], "config": batch["config"],
               "profiles": batch["profiles"], "ini": ini,
               "resp": {"cpu_usec": c["resp_after"]["cpu_usec"] - c["resp_before"]["cpu_usec"],
                        "rss_kb_before": c["resp_before"]["rss_kb"],
                        "rss_kb_after": c["resp_after"]["rss_kb"],
                        "hwm_kb_after": c["resp_after"]["hwm_kb"],
                        "restarted": c["resp_before"]["pid"] != c["resp_after"]["pid"]}}
        reasons = []
        if not ini.get("ok"):
            reasons.append(f"not established: {ini.get('error') or ini.get('ike_state')}")
        got = negotiated(ini.get("proposal", {}))
        rec["negotiated_ke"] = got
        if got != batch["expected_ke"]:
            reasons.append(f"key exchange {got}, expected {batch['expected_ke']}")
        if rec["resp"]["restarted"]:
            reasons.append("responder restarted")
        for side in ("left", "right"):
            p = pcaps[side].get(ini.get("ispi") or "")
            rec[f"wire_{side}"] = p
            if p is None or not p.get("complete"):
                reasons.append(f"set-up incomplete in the {side} capture")
        rec["valid"] = not reasons
        rec["invalid_reasons"] = reasons
        records.append(rec)

    with open(batch_dir / "runs.jsonl", "w") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")

    valid = [r for r in records if r["valid"] and not r["warmup"]]
    measured = [r for r in records if not r["warmup"]]
    print(f"batch {batch_dir.name}: {batch['config']} ({batch['expected_ke']}), "
          f"profile {' '.join(batch['profiles'])}, daemon {batch['daemon_mode']}, "
          f"scripts {batch['commit']}{' + uncommitted lab/' if batch['lab_dirty'] else ''}")
    print(f"valid runs: {len(valid)}/{len(measured)} (+{len(records) - len(measured)} warm-up)")
    for r in measured:
        if not r["valid"]:
            print(f"  run {r['run']} invalid: {'; '.join(r['invalid_reasons'])}")
    print(f"clock offsets vs host [s]: start {batch['clock_offset_s_start']}, "
          f"end {batch['clock_offset_s_end']}")
    if not valid:
        return

    rows = [
        ("client set-up (initiate -> CHILD_SA)", "ms", lambda r: r["ini"]["setup_ms"]),
        ("wire handshake (left capture)", "ms", lambda r: r["wire_left"]["handshake_ms"]),
        ("  IKE_SA_INIT", "ms", lambda r: r["wire_left"]["init_ms"]),
        ("  IKE_INTERMEDIATE (all)", "ms", lambda r: r["wire_left"]["inter_ms"]),
        ("  IKE_AUTH", "ms", lambda r: r["wire_left"]["auth_ms"]),
        ("charon CPU, initiator", "ms", lambda r: r["ini"]["cpu_usec"] / 1000),
        ("charon CPU, responder", "ms", lambda r: r["resp"]["cpu_usec"] / 1000),
        ("charon RSS after, initiator", "KiB", lambda r: r["ini"]["rss_kb_after"]),
        ("charon RSS after, responder", "KiB", lambda r: r["resp"]["rss_kb_after"]),
        ("IKE bytes (left)", "B", lambda r: r["wire_left"]["bytes"]),
        ("IKE frames (left)", "", lambda r: r["wire_left"]["frames"]),
        ("IKE fragments (left)", "", lambda r: r["wire_left"]["ike_fragments"]),
        ("IP fragments (left / right)", "", lambda r: f"{r['wire_left']['ip_fragments']} / {r['wire_right']['ip_fragments']}"),
    ]
    fmt = "{:<40} {:>10} {:>10} {:>10} {:>10}  {}"
    print(fmt.format("metric (valid runs)", "median", "p5", "p95", "IQR", "unit"))
    for label, unit, get in rows:
        values = [get(r) for r in valid]
        values = [v for v in values if v is not None]
        if not values:
            print(fmt.format(label, "-", "", "", "", unit))
            continue
        if isinstance(values[0], str):
            distinct = sorted(set(values))
            print(fmt.format(label, distinct[0] if len(distinct) == 1 else "varies", "", "", "", unit))
            continue
        v = sorted(values)
        q = statistics.quantiles(v, n=20, method="inclusive") if len(v) > 1 else [v[0]] * 19
        q4 = statistics.quantiles(v, n=4, method="inclusive") if len(v) > 1 else [v[0]] * 3
        num = lambda x: f"{x:.2f}" if isinstance(x, float) and x % 1 else f"{x:g}"  # noqa: E731
        print(fmt.format(label, num(statistics.median(v)), num(q[0]), num(q[18]),
                         num(q4[2] - q4[0]), unit))


if __name__ == "__main__":
    main(sys.argv[1:])
