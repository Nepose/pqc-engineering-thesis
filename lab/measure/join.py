#!/usr/bin/env python3
"""Joins a batch's client records with its pcap statistics and prints a summary (step L6).

  join.py <batch dir>      writes <batch dir>/runs.jsonl, prints the summary

Runs on the host; standard library only. The join key is the initiator SPI, which the
client reads from VICI and pcap_stats.py reads from the IKE header.

Scenario S1 (batch.json "scenario"): one record per set-up, as always. Scenarios S2-S5: one record
per rekey (rekey_record below): client time of the procedure (VICI), time per exchange and totals
from the pcap of pqc-wan (wire-left.jsonl from rekey_wire.py, the same single-clock method as S1),
IKE bytes, messages, fragments, charon CPU and RSS of both peers, the negotiated proposal, the
ESP continuity probe, and the validity checks.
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


SETUP = ("IKE_SA_INIT", "IKE_INTERMEDIATE", "IKE_AUTH")


def n_additional(expected_ke):
    """Additional key exchanges (RFC 9370) in CURVE_25519/KE1_ML_KEM_768 notation."""
    return expected_ke.count("/KE")


def cut_rekey(scen, wire, old_ispi, new_ispi):
    """The exchanges of one rekey out of the IKE messages of a capture (rekey_wire.py).

    s2-s4: CREATE_CHILD_SA (+ IKE_FOLLOWUP_KE) on the old SA, then its first INFORMATIONAL (the
    delete of the old Child SA or IKE SA). s5: the new SA's set-up, plus the old SA's first
    INFORMATIONAL (the delete of the old SA, before or after the set-up).
    Returns (rekey exchanges, delete exchange or None, problems)."""
    old = wire.get(old_ispi, [])
    problems = []
    if scen == "s5":
        # Only the set-up of the new SA: later exchanges on it (e.g. the delete sent when the
        # run terminates the tunnel) are not part of the reauthentication.
        exs = []
        for e in wire.get(new_ispi or "", []):
            if e["exchange"] not in ("IKE_SA_INIT", "IKE_INTERMEDIATE", "IKE_AUTH"):
                break
            exs.append(e)
        if not exs:
            problems.append("the new IKE SA is not in the capture")
        delete = next((e for e in old if e["exchange"] == "INFORMATIONAL"), None)
        return exs, delete, problems
    start = next((i for i, e in enumerate(old) if e["exchange"] == "CREATE_CHILD_SA"), None)
    if start is None:
        return [], None, ["no CREATE_CHILD_SA of the old SA in the capture"]
    exs = []
    for e in old[start:]:
        if e["exchange"] not in ("CREATE_CHILD_SA", "IKE_FOLLOWUP_KE"):
            break
        exs.append(e)
    delete = next((e for e in old[start + len(exs):] if e["exchange"] == "INFORMATIONAL"), None)
    return exs, delete, problems


def wire_summary(scen, wire, old_ispi, new_ispi, n_add):
    """Time per exchange (ms from the first rekey frame), totals and pattern check of one capture."""
    exs, delete, problems = cut_rekey(scen, wire, old_ispi, new_ispi)
    if not exs:
        return None, problems or ["no rekey exchanges in the capture"]
    allx = exs + ([delete] if delete else [])
    full = [e for e in allx if "request" in e and "response" in e]
    if len(full) != len(allx):
        problems.append("a rekey exchange has no request or no response in the capture")
    if delete is None:
        problems.append("no delete exchange of the old SA in the capture")
    if not full:
        return None, problems
    t0 = min(e["request"]["t_first"] for e in full)
    ms = lambda t: round((t - t0) * 1000, 3)  # noqa: E731
    rek = [e for e in exs if e in full]
    out = {"exchanges": [{"exchange": e["exchange"], "mid": e["mid"],
                          "start_ms": ms(e["request"]["t_first"]),
                          "ms": round((e["response"]["t_last"] - e["request"]["t_first"]) * 1000, 3),
                          "request_bytes": e["request"]["bytes"], "response_bytes": e["response"]["bytes"],
                          "request_frames": e["request"]["frames"], "response_frames": e["response"]["frames"],
                          "ike_fragments": e["request"]["ike_fragments"] + e["response"]["ike_fragments"],
                          "ip_fragments": e["request"]["ip_fragments"] + e["response"]["ip_fragments"]}
                         for e in full]}
    out["total_ms"] = ms(max(e["response"]["t_last"] for e in full))
    if rek:
        r0 = min(e["request"]["t_first"] for e in rek)
        out["rekey_ms"] = round((max(e["response"]["t_last"] for e in rek) - r0) * 1000, 3)
        out["rekey_start_ms"] = ms(r0)
    if delete in full:
        out["delete_ms"] = round((delete["response"]["t_last"] - delete["request"]["t_first"]) * 1000, 3)
    for name in ("CREATE_CHILD_SA", "IKE_FOLLOWUP_KE", "IKE_SA_INIT", "IKE_INTERMEDIATE", "IKE_AUTH"):
        sel = [e for e in out["exchanges"] if e["exchange"] == name]
        if sel:
            out[name.lower() + "_ms"] = round(sum(e["ms"] for e in sel), 3)

    def total(key, xs):
        return sum(e["request"][key] + e["response"][key] for e in xs)
    out["messages"] = 2 * len(rek)
    out["messages_total"] = 2 * len(full)
    out["bytes"] = total("bytes", rek)
    out["bytes_total"] = total("bytes", full)
    out["frames"] = total("frames", rek)
    out["frames_total"] = total("frames", full)
    out["ike_fragments"] = total("ike_fragments", rek)
    out["ip_fragments"] = total("ip_fragments", rek)
    out["ip_fragments_total"] = total("ip_fragments", full)
    names = [e["exchange"] for e in exs]
    # The exchanges RFC 7296 and RFC 9370 predict (as rekey-check.sh step 4).
    want = {"s2": ["CREATE_CHILD_SA"],
            "s3": ["CREATE_CHILD_SA"] + ["IKE_FOLLOWUP_KE"] * n_add,
            "s4": ["CREATE_CHILD_SA"] + ["IKE_FOLLOWUP_KE"] * n_add,
            "s5": ["IKE_SA_INIT"] + ["IKE_INTERMEDIATE"] * n_add + ["IKE_AUTH"]}[scen]
    if names != want:
        problems.append(f"exchanges {names}, expected {want}")
    return out, problems


def load_wire(path):
    return {r["ispi"]: r["exchanges"] for r in load(path)}


def probe_record(rec_probe, recv, rekey):
    """Sender and receiver of the ESP probe merged: sent, lost, late, max gap, where the gap is."""
    if not recv or not rec_probe:
        return None
    sent = rec_probe["sent"]
    out = {"sent": sent, "received": recv["received"], "lost": sent - recv["received"],
           "late": recv.get("late"), "late_threshold_ms": recv.get("late_threshold_ms"),
           "max_gap_ms": recv.get("max_gap_ms"), "max_extra_delay_ms": recv.get("max_extra_delay_ms"),
           "reordered": recv["reordered"], "duplicates": recv["duplicates"],
           "interval_ms": rec_probe["interval_ms"], "send_errors": rec_probe["send_errors"],
           "max_send_lateness_ms": rec_probe["max_send_lateness_ms"],
           "lost_ranges": recv.get("lost_ranges")}
    if recv.get("max_gap_after_seq") is not None:
        # The gap starts when the packet before it was sent; relative to the rekey command.
        sent_ns = rec_probe["t0_ns"] + recv["max_gap_after_seq"] * rec_probe["interval_ms"] * 1e6
        out["max_gap_start_ms_after_rekey_start"] = round((sent_ns - rekey["mono_start_ns"]) / 1e6, 1)
    return out


def rekey_records(batch_dir, batch):
    scen = batch["scenario"]
    n_add = n_additional(batch["expected_ke"])
    wire = {side: load_wire(batch_dir / f"wire-{side}.jsonl") for side in ("left", "right")}
    records = []
    for c in load(batch_dir / "client.jsonl"):
        ini, rk = c["ini"], c.get("rekey")
        rec = {"run": c["run"], "warmup": c["warmup"], "scenario": scen, "config": batch["config"],
               "profiles": batch["profiles"], "ini": ini, "rekey": rk}
        reasons = []
        if not ini.get("ok"):
            reasons.append(f"tunnel not established: {ini.get('error') or ini.get('ike_state')}")
        if rk is None:
            reasons.append("no rekey was triggered")
            rk = {}
        elif not rk.get("ok"):
            reasons.append(f"rekey failed: {rk.get('error')}")
        resp = {"cpu_usec": c["resp_after"]["cpu_usec"] - c["resp_before"]["cpu_usec"],
                "rss_kb_before": c["resp_before"]["rss_kb"], "rss_kb_after": c["resp_after"]["rss_kb"],
                "hwm_kb_after": c["resp_after"]["hwm_kb"],
                "restarted": c["resp_before"]["pid"] != c["resp_after"]["pid"]}
        rec["resp"] = resp
        if resp["restarted"]:
            reasons.append("responder restarted")
        new = rk.get("new") or {}
        got = negotiated(new.get("proposal", {})) if new else None
        rec["negotiated_ke"] = got
        if new and got != batch["expected_ke"]:
            reasons.append(f"IKE key exchange {got}, expected {batch['expected_ke']}")
        # Child SA proposal as swanctl prints it: s3 must carry the key exchange, s2 must not.
        esp = new.get("child_esp")
        rec["child_proposal"] = esp
        if scen == "s3" and new and not (esp and esp.endswith("/" + batch["expected_ke"])):
            reasons.append(f"new Child SA '{esp}', expected the key exchange {batch['expected_ke']}")
        if scen == "s2" and new and esp and "/" in esp:
            reasons.append(f"new Child SA '{esp}' carries a key exchange")
        if rk and not rk.get("new_installed"):
            reasons.append("new SA not installed")
        if rk and not rk.get("old_deleted"):
            reasons.append("old SA not deleted")
        if rk and rk.get("ike_sas") != 1:
            reasons.append(f"{rk.get('ike_sas')} IKE SAs after the rekey, expected 1")
        old_ispi, new_ispi = (rk.get("old") or {}).get("ispi") or ini.get("ispi"), new.get("ispi")
        for side in ("left", "right"):
            w, problems = wire_summary(scen, wire[side], old_ispi, new_ispi, n_add)
            rec[f"wire_{side}"] = w
            reasons += [f"{side} capture: {p}" for p in problems]
        rec["probe"] = probe_record(rk.get("probe"), c.get("probe_recv"), rk) if rk else None
        if batch.get("probe") and rk and rec["probe"] is None:
            reasons.append("the ESP probe delivered no record")
        elif rec["probe"] and rec["probe"]["sent"] == 0:
            reasons.append("the ESP probe sent nothing")
        rec["valid"] = not reasons
        rec["invalid_reasons"] = reasons
        records.append(rec)
    return records


def rekey_summary(batch, records):
    scen = batch["scenario"]
    valid = [r for r in records if r["valid"] and not r["warmup"]]
    rows = [
        ("client rekey (VICI command -> done)", "ms", lambda r: r["rekey"]["rekey_ms"]),
        ("wire rekey (left capture)", "ms", lambda r: r["wire_left"]["rekey_ms"]),
        ("wire total incl. delete (left)", "ms", lambda r: r["wire_left"]["total_ms"]),
        ("  CREATE_CHILD_SA", "ms", lambda r: r["wire_left"].get("create_child_sa_ms")),
        ("  IKE_FOLLOWUP_KE (all)", "ms", lambda r: r["wire_left"].get("ike_followup_ke_ms")),
        ("  IKE_SA_INIT", "ms", lambda r: r["wire_left"].get("ike_sa_init_ms")),
        ("  IKE_INTERMEDIATE (all)", "ms", lambda r: r["wire_left"].get("ike_intermediate_ms")),
        ("  IKE_AUTH", "ms", lambda r: r["wire_left"].get("ike_auth_ms")),
        ("  delete of the old SA", "ms", lambda r: r["wire_left"].get("delete_ms")),
        ("charon CPU, initiator", "ms", lambda r: r["rekey"]["cpu_usec"] / 1000),
        ("charon CPU, responder", "ms", lambda r: r["resp"]["cpu_usec"] / 1000),
        ("charon RSS after, initiator", "KiB", lambda r: r["rekey"]["rss_kb_after"]),
        ("charon RSS after, responder", "KiB", lambda r: r["resp"]["rss_kb_after"]),
        ("IKE messages (rekey exchanges)", "", lambda r: r["wire_left"]["messages"]),
        ("IKE bytes (rekey exchanges, left)", "B", lambda r: r["wire_left"]["bytes"]),
        ("IKE bytes (incl. delete, left)", "B", lambda r: r["wire_left"]["bytes_total"]),
        ("IKE fragments", "", lambda r: r["wire_left"]["ike_fragments"]),
        ("IP fragments (left / right)", "", lambda r: f"{r['wire_left']['ip_fragments']} / {r['wire_right']['ip_fragments']}"),
        ("probe: packets sent", "", lambda r: r["probe"]["sent"] if r["probe"] else None),
        ("probe: packets lost", "", lambda r: r["probe"]["lost"] if r["probe"] else None),
        ("probe: packets late", "", lambda r: r["probe"]["late"] if r["probe"] else None),
        ("probe: max gap between packets", "ms", lambda r: r["probe"]["max_gap_ms"] if r["probe"] else None),
    ]
    summarise(rows, valid)
    if valid and any(r["probe"] for r in valid):
        n = sum(1 for r in valid if r["probe"])
        hit = sum(1 for r in valid if r["probe"] and r["probe"]["lost"] > 0)
        print(f"probe: {hit}/{n} valid rekeys lost at least one packet (interval {batch.get('probe_interval_ms')} ms)")


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    batch_dir = Path(argv[0])
    batch = json.loads((batch_dir / "batch.json").read_text())
    if batch.get("scenario", "s1") != "s1":
        return main_rekey(batch_dir, batch)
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
    summarise(rows, valid)


def summarise(rows, valid):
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


def main_rekey(batch_dir, batch):
    records = rekey_records(batch_dir, batch)
    with open(batch_dir / "runs.jsonl", "w") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
    valid = [r for r in records if r["valid"] and not r["warmup"]]
    measured = [r for r in records if not r["warmup"]]
    extra = f", auth {batch['auth']}" if batch.get("auth") not in (None, "cert") else ""
    extra += f", loss {batch['loss_pct']} %" if batch.get("loss_pct") else ""
    extra += f", MTU {batch['mtu']}" if batch.get("mtu") not in (None, 1500) else ""
    print(f"batch {batch_dir.name}: {batch['scenario']} {batch['config']} ({batch['expected_ke']}), "
          f"profile {' '.join(batch['profiles'])}{extra}, daemon {batch['daemon_mode']}, "
          f"scripts {batch['commit']}{' + uncommitted lab/' if batch['lab_dirty'] else ''}")
    print(f"valid rekeys: {len(valid)}/{len(measured)} (+{len(records) - len(measured)} warm-up)")
    for r in measured:
        if not r["valid"]:
            print(f"  run {r['run']} invalid: {'; '.join(r['invalid_reasons'])}")
    print(f"clock offsets vs host [s]: start {batch.get('clock_offset_s_start')}, "
          f"end {batch.get('clock_offset_s_end')}")
    if valid:
        rekey_summary(batch, records)


if __name__ == "__main__":
    main(sys.argv[1:])
