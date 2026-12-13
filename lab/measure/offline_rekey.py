#!/usr/bin/env python3
"""Offline test of the rekey records (A1): rebuild them from a raw dir of lab/checks/rekey-check.sh.

  offline_rekey.py <results/raw/rekey/<id>-<scenario>-<UTC>> [<output dir>]

No lab, no tshark: rekey_wire.py reads the two pcaps with its built-in reader. rekey-check.sh did not
run the VICI client or the probe, so the client part (timing, CPU, probe) is absent; the proposal and
SPIs are taken from the report next to the raw dir (results/rekey/<name>.txt). The wire part and the
validity checks are the real code path of join.py.
"""
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import join  # noqa: E402
import rekey_wire  # noqa: E402


def ke_expect(ke):
    e = re.sub(r"-ke([1-7])_", r"/KE\1_", ke)
    e = e.replace("x25519", "CURVE_25519")
    e = re.sub(r"ecp(\d+)", r"ECP_\1", e)
    return re.sub(r"mlkem(\d+)", r"ML_KEM_\1", e)


def main(argv):
    if not 1 <= len(argv) <= 2:
        sys.exit(__doc__)
    raw = Path(argv[0]).resolve()
    repo = HERE.parent.parent
    cfg, scen = raw.name.split("-")[:2]
    report = (repo / "results" / "rekey" / (raw.name + ".txt")).read_text()
    ke = next(line.split("\t")[1] for line in (repo / "lab/swanctl/matrix.tsv").read_text().splitlines()
              if line.split("\t")[0] == cfg)
    out = Path(argv[1]) if len(argv) == 2 else Path(tempfile.mkdtemp(prefix="rekey-offline-"))
    out.mkdir(parents=True, exist_ok=True)

    for side in ("left", "right"):
        with open(out / f"wire-{side}.jsonl", "w") as f:
            for r in rekey_wire.analyse(str(raw / f"{side}.pcap"), use_tshark=False):
                f.write(json.dumps(r, sort_keys=True) + "\n")
    # From the report: IKE SPI and inbound/outbound ESP SPI before ("== 1 up") and after ("== 2 rekey").
    up, after = report.split("== 2 rekey")[0], report.split("== 2 rekey")[1].split("== 3 traffic")[0]
    ike = lambda t: re.findall(r"ESTABLISHED, IKEv2, ([0-9a-f]+)_i", t)  # noqa: E731
    spis = lambda t, d: re.findall(rf"INSTALLED, TUNNEL.*?\n(?:.*\n)*?\s+{d}\s+([0-9a-f]+),", t)  # noqa: E731
    esp = re.findall(r"INSTALLED, TUNNEL, (ESP:[A-Za-z0-9_/-]+)", after)
    old = {"ispi": ike(up)[0], "spi_in": spis(up, "in")[0], "spi_out": spis(up, "out")[0]}
    new_ispi = ike(after)[0]
    proposal = {"encr-alg": "AES_GCM_16", "encr-keysize": "256", "prf-alg": "PRF_HMAC_SHA2_384"}
    first, *adds = re.split(r"-ke\d_", ke)
    expect = ke_expect(ke)
    proposal["dh-group"] = expect.split("/")[0]
    for i, a in enumerate(adds, 1):
        proposal[f"ake{i}"] = ke_expect(a)
    rekey = {"ok": True, "old": old, "new_installed": True, "old_deleted": True, "ike_sas": 1,
             "mono_start_ns": 0, "rekey_ms": None, "cpu_usec": 0, "rss_kb_after": 0, "hwm_kb_after": 0,
             "new": {"ispi": new_ispi, "proposal": proposal, "child_esp": esp[-1] if esp else None}}
    zero = {"pid": 1, "cpu_usec": 0, "rss_kb": 0, "hwm_kb": 0}
    client = {"run": 1, "warmup": False, "ini": {"ok": True, "ispi": old["ispi"]}, "rekey": rekey,
              "probe_recv": None, "resp_before": zero, "resp_after": zero}
    (out / "client.jsonl").write_text(json.dumps(client) + "\n")
    (out / "batch.json").write_text(json.dumps({
        "scenario": scen, "config": cfg, "ke": ke, "expected_ke": ke_expect(ke), "profiles": ["lan"],
        "daemon_mode": "lab", "commit": "offline", "lab_dirty": False, "probe": False,
        "loss_pct": 0, "mtu": 1500, "auth": "cert"}))
    join.main_rekey(out, json.loads((out / "batch.json").read_text()))
    print(json.dumps(json.loads((out / "runs.jsonl").read_text())["wire_left"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
