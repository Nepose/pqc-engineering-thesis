#!/usr/bin/env python3
"""IKE_SA_INIT load generator for measurement M2. Run as root on pqc-ini.

  flood.py extract <pcap> <out.bin>
        writes the UDP payload of the first IKE_SA_INIT request in an Ethernet capture
        (IP fragments reassembled), so a real request of the configuration can be replayed
  flood.py run <init.bin> <dst> <rate/s> <seconds>
        sends the request <rate> times per second for <seconds>, each time with a fresh
        random initiator SPI, from an ephemeral UDP port to <dst>:500, and counts the
        IKE_SA_INIT responses; prints one JSON line

Every request is a new, unauthenticated IKE_SA_INIT for the responder: a new SPI makes it a
new half-open IKE SA, and the responder computes its share of the key exchange before it
can know anything about the sender (for ML-KEM in IKE_SA_INIT, one Encaps). The sender
itself computes nothing, which is the asymmetry M2 measures. The KE data and the nonce are
replayed unchanged.

Responses are counted by kind: a normal response (carries a KE payload), a COOKIE request
(notify 16390, the responder refused to compute until the sender proves it receives
replies), and anything else (e.g. INVALID_KE_PAYLOAD, NO_PROPOSAL_CHOSEN).
"""
import json
import os
import socket
import struct
import sys
import threading
import time

IKE_PORT = 500
NOTIFY, KE = 41, 34
COOKIE = 16390


def pcap_frames(path):
    with open(path, "rb") as f:
        head = f.read(24)
        magic = struct.unpack("<I", head[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        linktype = struct.unpack(endian + "I", head[20:24])[0]
        if linktype != 1:
            sys.exit(f"capture link type {linktype}, expected Ethernet (1)")
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            incl = struct.unpack(endian + "IIII", rec)[2]
            yield f.read(incl)


def extract(pcap, out):
    """First IKE_SA_INIT request (UDP to port 500, flags: initiator, not response)."""
    frags = {}
    for frame in pcap_frames(pcap):
        if struct.unpack("!H", frame[12:14])[0] != 0x0800:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack("!H", ip[2:4])[0]
        ident = struct.unpack("!H", ip[4:6])[0]
        ff = struct.unpack("!H", ip[6:8])[0]
        more, offset = bool(ff & 0x2000), (ff & 0x1FFF) * 8
        if ip[9] != 17:
            continue
        key = (ip[12:16], ip[16:20], ident)
        parts = frags.setdefault(key, {})
        parts[offset] = (ip[ihl:total], more)
        # Reassemble when the datagram is complete: contiguous from 0 to a last fragment.
        pos, data = 0, b""
        while pos in parts:
            chunk, m = parts[pos]
            data += chunk
            pos += len(chunk)
            if not m:
                break
        else:
            continue
        if parts[pos - len(chunk)][1]:
            continue
        udp = data
        dport = struct.unpack("!H", udp[2:4])[0]
        ike = udp[8:]
        if dport == 4500 and ike[:4] == b"\0\0\0\0":
            ike = ike[4:]
        if dport not in (500, 4500) or len(ike) < 28:
            continue
        exch, flags = ike[18], ike[19]
        if exch == 34 and flags & 0x08 and not flags & 0x20:
            with open(out, "wb") as f:
                f.write(ike)
            print(json.dumps({"bytes": len(ike), "out": out}))
            return
    sys.exit("no IKE_SA_INIT request in the capture")


def kind(msg):
    """'response', 'cookie' or 'other' for an IKE_SA_INIT response."""
    if len(msg) < 28 or msg[18] != 34 or not msg[19] & 0x20:
        return None
    nxt, pos, seen_ke = msg[16], 28, False
    while nxt and pos + 4 <= len(msg):
        plen = struct.unpack("!H", msg[pos + 2:pos + 4])[0]
        if plen < 4:
            break
        if nxt == KE:
            seen_ke = True
        if nxt == NOTIFY and struct.unpack("!H", msg[pos + 6:pos + 8])[0] == COOKIE:
            return "cookie"
        nxt, pos = msg[pos], pos + plen
    return "response" if seen_ke else "other"


def run(init_bin, dst, rate, seconds):
    with open(init_bin, "rb") as f:
        msg = bytearray(f.read())
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
    sock.bind(("", 0))
    sock.settimeout(0.2)
    counts = {"response": 0, "cookie": 0, "other": 0}
    stop = threading.Event()

    def receiver():
        while not stop.is_set():
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            k = kind(data)
            if k:
                counts[k] += 1

    t = threading.Thread(target=receiver, daemon=True)
    t.start()
    interval = 1.0 / rate
    sent = send_errors = 0
    start = time.perf_counter()
    end = start + seconds
    nxt = start
    while True:
        now = time.perf_counter()
        if now >= end:
            break
        if now < nxt:
            time.sleep(min(nxt - now, 0.001))
            continue
        msg[0:8] = os.urandom(8)
        try:
            sock.sendto(msg, (dst, IKE_PORT))
            sent += 1
        except OSError:
            send_errors += 1
        nxt += interval
        if now - nxt > 0.5:  # fell behind by more than 0.5 s: do not burst to catch up
            nxt = now
    elapsed = time.perf_counter() - start
    time.sleep(2.0)  # late responses of the last requests
    stop.set()
    t.join()
    return {"target_rate": rate, "seconds": round(elapsed, 3), "sent": sent, "send_errors": send_errors,
            "sent_rate": round(sent / elapsed, 1), **counts,
            "response_rate": round(counts["response"] / elapsed, 1), "request_bytes": len(msg)}


def main(argv):
    if len(argv) == 3 and argv[0] == "extract":
        extract(argv[1], argv[2])
    elif len(argv) == 5 and argv[0] == "run":
        print(json.dumps(run(argv[1], argv[2], float(argv[3]), float(argv[4]))))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
