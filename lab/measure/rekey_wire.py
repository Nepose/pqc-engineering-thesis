#!/usr/bin/env python3
"""IKE messages of every IKE SA in a capture, with absolute times (scenarios S2-S5).

  rekey_wire.py <pcap> [--no-tshark]    one JSON line per IKE SA (keyed by the initiator SPI)

Same method as pcap_stats.py (clear IKE header and IP header only, fragments attributed
to their datagram by (source, destination, IP ID), IP reassembly off), but with two
differences that the rekey scenarios need:
  - an IKE SA is reported even when its IKE_SA_INIT is not in the capture, because a
    Child SA or IKE SA rekey runs as CREATE_CHILD_SA on an SA that was set up earlier;
  - times are absolute (epoch seconds), so exchanges of two SAs (reauthentication: the
    old SA's delete and the new SA's set-up) can be put on one time line.
join.py cuts the rekey out of these lines.

Per SA: {"ispi", "exchanges": [{"exchange", "mid", "request": {...}, "response": {...}}]}
with t_first and t_last (epoch s), frames, bytes (IP datagram lengths, fragments included),
ike_fragments and ip_fragments per message, in the order of first appearance.

By default tshark reads the capture (on pqc-wan, as pcap_stats.py). --no-tshark switches to a
small built-in reader of classic pcap files (Ethernet, Linux cooked or raw IPv4; UDP 500/4500),
which produces the same fields; it is for offline tests on a host without tshark.
"""
import collections
import json
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pcap_stats  # noqa: E402

FIELDS = pcap_stats.FIELDS
SKF = 53  # next-payload value of an IKE fragment payload (RFC 7383)


def rows_builtin(path):
    """Rows with the same keys as pcap_stats.rows(), read without tshark."""
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
             b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if magic not in kinds:
        raise ValueError(f"{path}: not a classic pcap file")
    end, unit = kinds[magic]
    link = struct.unpack(end + "I", data[20:24])[0]
    pos, n = 24, 0
    while pos + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(end + "IIII", data[pos:pos + 16])
        pkt = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        n += 1
        if link == 1:      # Ethernet, optional 802.1Q tags
            etype, off = struct.unpack(">H", pkt[12:14])[0], 14
            while etype in (0x8100, 0x88A8):
                etype, off = struct.unpack(">H", pkt[off + 2:off + 4])[0], off + 4
            if etype != 0x0800:
                continue
            ip = pkt[off:]
        elif link == 113:  # Linux cooked
            if struct.unpack(">H", pkt[14:16])[0] != 0x0800:
                continue
            ip = pkt[16:]
        elif link in (12, 101):
            ip = pkt
        else:
            raise ValueError(f"{path}: unsupported link type {link}")
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total_len, ident, flags_off = struct.unpack(">HHH", ip[2:8])
        frag_off = (flags_off & 0x1FFF) * 8
        row = dict.fromkeys(FIELDS, "")
        row.update({"frame.number": str(n), "frame.time_epoch": f"{sec + frac * unit:.9f}",
                    "ip.src": socket.inet_ntoa(ip[12:16]), "ip.dst": socket.inet_ntoa(ip[16:20]),
                    "ip.id": f"0x{ident:04x}", "ip.len": str(total_len),
                    "ip.flags.mf": "1" if flags_off & 0x2000 else "0",
                    "ip.frag_offset": str(frag_off)})
        if ip[9] == 17 and frag_off == 0 and len(ip) >= ihl + 8:
            sport, dport = struct.unpack(">HH", ip[ihl:ihl + 4])
            body = ip[ihl + 8:]
            if dport == 4500 or sport == 4500:
                body = body[4:] if body[:4] == b"\0\0\0\0" else b""  # else it is ESP in UDP
            if (sport in (500, 4500) or dport in (500, 4500)) and len(body) >= 28:
                nxt, _ver, exch, fl, mid = struct.unpack(">BBBBI", body[16:24])
                row.update({"isakmp.ispi": body[0:8].hex(), "isakmp.exchangetype": str(exch),
                            "isakmp.flag_r": "1" if fl & 0x20 else "0", "isakmp.messageid": str(mid)})
                if nxt == SKF and len(body) >= 34:
                    row["isakmp.frag.number"] = str(struct.unpack(">H", body[32:34])[0])
        yield row


def analyse(path, use_tshark=True):
    rows = pcap_stats.rows(path) if use_tshark else rows_builtin(path)
    sas = collections.OrderedDict()
    for f, parts in pcap_stats.datagrams(rows):
        ispi = pcap_stats.first(f["isakmp.ispi"]).replace(":", "").lower()
        exchange = pcap_stats.EXCHANGES.get(int(pcap_stats.first(f["isakmp.exchangetype"]) or 0), "other")
        mid = int(pcap_stats.first(f["isakmp.messageid"]) or "0", 0)
        side = "response" if pcap_stats.flag(f["isakmp.flag_r"]) else "request"
        ex = sas.setdefault(ispi, collections.OrderedDict()).setdefault(
            (exchange, mid), {"exchange": exchange, "mid": mid})
        d = ex.setdefault(side, {"t_first": None, "t_last": None, "frames": 0, "bytes": 0,
                                 "ike_fragments": 0, "ip_fragments": 0})
        for p in parts:
            t = float(p["frame.time_epoch"])
            d["t_first"] = t if d["t_first"] is None else min(d["t_first"], t)
            d["t_last"] = t if d["t_last"] is None else max(d["t_last"], t)
            d["frames"] += 1
            d["bytes"] += int(pcap_stats.first(p["ip.len"]))
            if pcap_stats.is_fragment(p):
                d["ip_fragments"] += 1
        if f["isakmp.frag.number"]:
            d["ike_fragments"] += 1
    for ispi, exs in sas.items():
        yield {"ispi": ispi, "exchanges": list(exs.values())}


def main(argv):
    args = [a for a in argv if a != "--no-tshark"]
    if len(args) != 1:
        sys.exit(__doc__)
    for record in analyse(args[0], use_tshark="--no-tshark" not in argv):
        print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
