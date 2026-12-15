#!/usr/bin/env python3
"""Turns the raw run records of an S1 campaign into one tidy CSV (analysis).

  runs.py <campaign.tsv> <out.csv>      one row per run, all configurations
  runs.py <batch-dir> <out.csv>         the same, for a single batch

Reads the batch directories named in the campaign TSV written by
lab/measure/campaign.sh (or one batch directory), the batch.json and runs.jsonl
inside each, and writes one row per run: configuration, profile, batch, round,
position, run, validity, and the metrics of the measurement client and of the
capture on pqc-wan. Invalid runs are kept, with their reasons. Raw data is only
read, never modified. Prints a per-configuration summary to stdout.
"""
import json
import sys
from pathlib import Path

import pandas as pd

METRICS = [
    "setup_ms", "wire_ms", "init_ms", "inter_ms", "auth_ms",
    "ike_bytes", "ike_frames", "ike_fragments",
    "ip_fragments_left", "ip_fragments_right",
    "cpu_ini_ms", "cpu_resp_ms",
    "rss_ini_kb", "rss_resp_kb", "hwm_ini_kb", "hwm_resp_kb",
    "init_req_b", "init_resp_b", "inter_req_b", "inter_resp_b",
    "auth_req_b", "auth_resp_b",
]
EXCHANGE_BYTES = {  # pcap exchange name -> (mid, output columns for req/resp)
    "IKE_SA_INIT": ("init_req_b", "init_resp_b"),
    "IKE_INTERMEDIATE": ("inter_req_b", "inter_resp_b"),
    "IKE_AUTH": ("auth_req_b", "auth_resp_b"),
}


def exchange_bytes(wire, name):
    """Bytes of the request and the response of one exchange, 0 if absent."""
    cols = EXCHANGE_BYTES[name]
    for e in (wire.get("exchanges") or []):
        if e.get("exchange") == name:
            return ((e.get("request") or {}).get("bytes"), (e.get("response") or {}).get("bytes"))
    return (0, 0) if name != "IKE_INTERMEDIATE" else (None, None)


def batch_rows(batch_dir, round_=None, position=None):
    batch = json.loads((batch_dir / "batch.json").read_text())
    profile = "+".join(batch["profiles"])
    rows = []
    for line in (batch_dir / "runs.jsonl").read_text().splitlines():
        r = json.loads(line)
        wire = r.get("wire_left") or {}
        cpu_ini = (r["ini"] or {}).get("cpu_usec")
        cpu_resp = (r.get("resp") or {}).get("cpu_usec")
        row = {
            "scenario": batch["scenario"],
            "config": batch["config"],
            "profile": profile,
            "loss_pct": batch.get("loss_pct", 0),
            "mtu": batch.get("mtu", 1500),
            "batch": batch_dir.name,
            "round": round_,
            "position": position,
            "run": r["run"],
            "warmup": r["warmup"],
            "valid": r["valid"],
            "invalid_reasons": "; ".join(r["invalid_reasons"]),
            "negotiated_ke": r.get("negotiated_ke"),
            "setup_ms": (r["ini"] or {}).get("setup_ms"),
            "wire_ms": wire.get("handshake_ms"),
            "init_ms": wire.get("init_ms"),
            "inter_ms": wire.get("inter_ms"),
            "auth_ms": wire.get("auth_ms"),
            "ike_bytes": wire.get("bytes"),
            "ike_frames": wire.get("frames"),
            "ike_fragments": wire.get("ike_fragments"),
            "ip_fragments_left": wire.get("ip_fragments"),
            "cpu_ini_ms": cpu_ini / 1000 if cpu_ini is not None else None,
            "cpu_resp_ms": cpu_resp / 1000 if cpu_resp is not None else None,
            "rss_ini_kb": (r["ini"] or {}).get("rss_kb_after"),
            "rss_resp_kb": (r.get("resp") or {}).get("rss_kb_after"),
            "hwm_ini_kb": (r["ini"] or {}).get("hwm_kb_after"),
            "hwm_resp_kb": (r.get("resp") or {}).get("hwm_kb_after"),
        }
        for name, (req, resp) in EXCHANGE_BYTES.items():
            row[req], row[resp] = exchange_bytes(wire, name)
        rows.append(row)
    return rows


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    src, out = Path(argv[0]), Path(argv[1])

    if src.suffix == ".tsv":
        lines = src.read_text().splitlines()
        rows = []
        header = lines[0].split("\t")
        for line in lines[1:]:
            f = dict(zip(header, line.split("\t")))
            rows += batch_rows(src.parent / f["batch"], int(f["round"]), int(f["position"]))
    else:
        rows = batch_rows(src)

    df = pd.DataFrame(rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)

    valid = df[~df["warmup"] & df["valid"]]
    print(f"{len(df)} runs ({len(valid)} valid, not warm-up) -> {out}")
    cols = ["setup_ms", "wire_ms", "ike_bytes", "cpu_ini_ms"]
    summary = valid.groupby("config")[cols].median().reindex(
        ["c1", "c2", "c3", "p512", "p768", "p1024", "h512", "h768", "h768p", "h1024", "h1024m"]).dropna(how="all")
    print(summary.round(2).to_string())


if __name__ == "__main__":
    main(sys.argv[1:])
