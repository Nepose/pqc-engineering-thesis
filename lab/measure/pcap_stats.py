#!/usr/bin/env python3
"""Per-IKE-SA statistics of a capture on pqc-wan (step L6). Runs where tshark is.

  pcap_stats.py <pcap>     one JSON line per IKE SA (keyed by the initiator SPI)

Only the clear IKE header and the IP header are used, so no session keys are needed:
the exchange type, message ID, response flag and the RFC 7383 fragment numbers are all
outside the encryption. IP reassembly in tshark is switched off: the IKE header is read
from the first fragment of each datagram (offset 0, which carries the UDP header), and the
other fragments are attributed to it by (source, destination, IP ID). Wireshark's own
reassembly does not mark every fragment in a single pass, so it would undercount.

Per IKE SA:
  exchanges            per (exchange, message ID): request and response times in ms from the
                       first IKE_SA_INIT request, frames, bytes, IKE fragments, IP fragments
  handshake_ms         first IKE_SA_INIT request -> last frame of the IKE_AUTH response
  init_ms, inter_ms, auth_ms
                       duration of IKE_SA_INIT, of all IKE_INTERMEDIATE, of IKE_AUTH
                       (request's first frame to response's last frame)
  bytes, frames, ike_fragments, ip_fragments
                       totals of the set-up (IKE_SA_INIT to IKE_AUTH), both directions;
                       bytes are IP datagram lengths (ip.len) of every frame, fragments included
"""
import collections
import json
import subprocess
import sys

EXCHANGES = {34: "IKE_SA_INIT", 35: "IKE_AUTH", 36: "CREATE_CHILD_SA", 37: "INFORMATIONAL",
             43: "IKE_INTERMEDIATE", 44: "IKE_FOLLOWUP_KE"}
SETUP = ("IKE_SA_INIT", "IKE_INTERMEDIATE", "IKE_AUTH")
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ip.id", "ip.len",
          "ip.flags.mf", "ip.frag_offset", "isakmp.ispi", "isakmp.exchangetype", "isakmp.flag_r",
          "isakmp.messageid", "isakmp.frag.number"]


def first(value):
    return value.split(",")[0] if value else ""


def flag(value):
    return first(value) in ("1", "True", "true")


def rows(pcap):
    cmd = ["tshark", "-n", "-r", pcap, "-o", "ip.defragment:FALSE", "-T", "fields", "-E", "separator=/t",
           "-E", "occurrence=a", "-E", "aggregator=,"]
    for field in FIELDS:
        cmd += ["-e", field]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        yield dict(zip(FIELDS, line.split("\t")))


def is_fragment(f):
    return flag(f["ip.flags.mf"]) or int(first(f["ip.frag_offset"]) or 0) > 0


def datagrams(frames):
    """Frames grouped into IP datagrams; the head is the frame with the IKE header."""
    groups = collections.OrderedDict()
    for f in frames:
        key = ((f["ip.src"], f["ip.dst"], f["ip.id"]) if is_fragment(f)
               else ("frame", f["frame.number"]))
        groups.setdefault(key, []).append(f)
    for parts in groups.values():
        head = next((p for p in parts if p["isakmp.ispi"]), None)
        if head is not None:
            yield head, parts


def analyse(pcap):
    sas = collections.OrderedDict()
    for f, parts in datagrams(rows(pcap)):
        ispi = first(f["isakmp.ispi"]).replace(":", "").lower()
        exchange = EXCHANGES.get(int(first(f["isakmp.exchangetype"]) or 0), "other")
        mid = int(first(f["isakmp.messageid"]) or "0", 0)
        side = "response" if flag(f["isakmp.flag_r"]) else "request"
        sa = sas.setdefault(ispi, collections.OrderedDict())
        msg = sa.setdefault((exchange, mid), {"exchange": exchange, "mid": mid})
        d = msg.setdefault(side, {"t_first": None, "t_last": None, "frames": 0, "bytes": 0,
                                  "ike_fragments": 0, "ip_fragments": 0})
        for p in parts:
            t = float(p["frame.time_epoch"])
            d["t_first"] = t if d["t_first"] is None else min(d["t_first"], t)
            d["t_last"] = t if d["t_last"] is None else max(d["t_last"], t)
            d["frames"] += 1
            d["bytes"] += int(first(p["ip.len"]))
            if is_fragment(p):
                d["ip_fragments"] += 1
        if f["isakmp.frag.number"]:
            d["ike_fragments"] += 1

    for ispi, sa in sas.items():
        yield summarise(ispi, sa)


def summarise(ispi, sa):
    msgs = list(sa.values())
    init = next((m for m in msgs if m["exchange"] == "IKE_SA_INIT" and "request" in m), None)
    if init is None:
        return {"ispi": ispi, "complete": False}
    t0 = init["request"]["t_first"]
    ms = lambda t: round((t - t0) * 1000, 3)  # noqa: E731

    def span(names):
        sel = [m for m in msgs if m["exchange"] in names and "request" in m and "response" in m]
        if not sel:
            return None
        return round((max(m["response"]["t_last"] for m in sel)
                      - min(m["request"]["t_first"] for m in sel)) * 1000, 3)

    out = {"ispi": ispi, "exchanges": [], "bytes": 0, "frames": 0, "ike_fragments": 0,
           "ip_fragments": 0}
    for m in msgs:
        e = {"exchange": m["exchange"], "mid": m["mid"]}
        for side in ("request", "response"):
            if side in m:
                d = m[side]
                e[side] = {"t_ms": ms(d["t_first"]), "t_last_ms": ms(d["t_last"]),
                           "frames": d["frames"], "bytes": d["bytes"],
                           "ike_fragments": d["ike_fragments"], "ip_fragments": d["ip_fragments"]}
                if m["exchange"] in SETUP:
                    for k in ("bytes", "frames", "ike_fragments", "ip_fragments"):
                        out[k] += d[k]
        out["exchanges"].append(e)
    auth = [m for m in msgs if m["exchange"] == "IKE_AUTH" and "response" in m]
    out["complete"] = bool(auth)
    out["handshake_ms"] = ms(max(m["response"]["t_last"] for m in auth)) if auth else None
    out["init_ms"] = span(("IKE_SA_INIT",))
    out["inter_ms"] = span(("IKE_INTERMEDIATE",))
    out["auth_ms"] = span(("IKE_AUTH",))
    out["intermediate_exchanges"] = sum(1 for m in msgs if m["exchange"] == "IKE_INTERMEDIATE")
    out["t0_epoch"] = t0
    return out


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    for record in analyse(argv[0]):
        print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
