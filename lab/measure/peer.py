#!/usr/bin/env python3
"""Measurement client on a peer (step L6). Run as root inside pqc-ini or pqc-resp.

  peer.py stats                       charon's CPU time and memory, as one JSON line
  peer.py initiate <conn> <child> [timeout=<s>]
                                      one IKE SA + CHILD_SA set-up through VICI, as one JSON line
  peer.py terminate <conn> [timeout=<s>]
                                      tear the IKE SA down and wait until it is gone
  peer.py rekey <conn> <child> <s2|s3|s4|s5> [probe=<dst>:<port>:<interval ms>] [lead=<s>] [timeout=<s>]
                                      one rekeying procedure of an established tunnel, as one JSON line
  peer.py probe-recv <port> [late_ms=20] [idle_s=5] [max_s=60]
                                      ESP continuity probe, receiving end (run in the lan netns)
  peer.py probe-send <dst> <port> <interval ms>
                                      ESP continuity probe, sending end (run in the lan netns; the
                                      rekey command starts it itself)

The set-up time comes from the monotonic clock of this process: from the VICI initiate
request until charon reports the CHILD_SA established. It includes one local VICI round
trip, which is the same for every configuration. The per-exchange times come from the pcap
on pqc-wan instead (pcap_stats.py), so the two can be compared.

CPU is the cgroup counter of strongswan.service (microseconds, all threads), not
/proc/<pid>/stat, whose 10 ms ticks are coarser than a whole handshake.
The VICI Python package is the one shipped in the strongSwan source tree, so it always
matches the daemon's version; nothing is installed from the network.
"""
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

SRC = "/usr/local/src/strongswan-{v}/src/libcharon/plugins/vici/python"
CGROUP = "/sys/fs/cgroup/system.slice/strongswan.service"


def import_vici():
    version = os.environ.get("STRONGSWAN_VERSION")
    if not version:
        sys.exit("STRONGSWAN_VERSION not set (source lab.env)")
    sys.path.insert(0, SRC.format(v=version))
    import vici  # noqa: E402
    return vici


def charon_stats():
    """CPU (cgroup) and memory (charon's VmRSS/VmHWM) of the running daemon."""
    cpu = {}
    with open(f"{CGROUP}/cpu.stat") as f:
        for line in f:
            key, value = line.split()
            cpu[key] = int(value)
    pid = int(subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "strongswan"],
                             capture_output=True, text=True, check=True).stdout.strip())
    mem = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            key, _, value = line.partition(":")
            if key in ("VmRSS", "VmHWM", "Threads"):
                mem[key] = int(value.split()[0])
    return {"pid": pid, "cpu_usec": cpu["usage_usec"], "user_usec": cpu["user_usec"],
            "system_usec": cpu["system_usec"], "rss_kb": mem["VmRSS"], "hwm_kb": mem["VmHWM"],
            "threads": mem["Threads"]}


def text(value):
    return value.decode() if isinstance(value, bytes) else value


def find_ike(session, conn):
    for entry in session.list_sas({"ike": conn}):
        if conn in entry:
            return entry[conn]
    return None


def initiate(conn, child, timeout_ms=30000):
    vici = import_vici()
    session = vici.Session()
    record = {"conn": conn, "child": child, "ok": False, "error": None}
    if find_ike(session, conn) is not None:
        record["error"] = "an IKE SA of this connection already exists"
        return record

    before = charon_stats()
    ike_up = child_up = None
    start = time.monotonic_ns()
    try:
        # loglevel 0: only the control messages, so streaming the log costs the daemon little.
        for log in session.initiate({"child": child, "ike": conn, "timeout": timeout_ms,
                                     "loglevel": 0}):
            now = time.monotonic_ns()
            msg = text(log.get("msg", b""))
            if ike_up is None and msg.startswith("IKE_SA ") and " established between " in msg:
                ike_up = now
            if child_up is None and msg.startswith("CHILD_SA ") and " established with SPIs " in msg:
                child_up = now
    except vici.exception.CommandException as e:
        record["error"] = str(e)
    end = time.monotonic_ns()
    after = charon_stats()

    ike = find_ike(session, conn)
    record["setup_ms"] = (end - start) / 1e6
    record["ike_up_ms"] = (ike_up - start) / 1e6 if ike_up else None
    record["child_up_ms"] = (child_up - start) / 1e6 if child_up else None
    record["cpu_usec"] = after["cpu_usec"] - before["cpu_usec"]
    record["rss_kb_before"] = before["rss_kb"]
    record["rss_kb_after"] = after["rss_kb"]
    record["hwm_kb_after"] = after["hwm_kb"]
    record["pid"] = after["pid"]
    if before["pid"] != after["pid"]:
        record["error"] = "charon restarted during the run"
    if ike is not None:
        record["ike_state"] = text(ike.get("state"))
        record["ispi"] = text(ike.get("initiator-spi"))
        record["rspi"] = text(ike.get("responder-spi"))
        record["proposal"] = {k: text(ike[k]) for k in
                              ("encr-alg", "encr-keysize", "integ-alg", "prf-alg", "dh-group",
                               "ake1", "ake2", "ake3", "ake4", "ake5", "ake6", "ake7")
                              if k in ike}
        children = ike.get("child-sas", {})
        record["child_state"] = next((text(c.get("state")) for c in children.values()), None)
    record["ok"] = (record["error"] is None and record.get("ike_state") == "ESTABLISHED"
                    and record.get("child_state") == "INSTALLED")
    return record


def terminate(conn, timeout_ms=10000):
    vici = import_vici()
    session = vici.Session()
    if find_ike(session, conn) is None:
        return {"conn": conn, "terminated": False}
    record = {"conn": conn, "error": None, "forced": False}
    try:
        for _ in session.terminate({"ike": conn, "timeout": timeout_ms, "loglevel": -1}):
            pass
    except vici.exception.CommandException as e:
        # Under packet loss the response to the DELETE can be lost. The responder has already
        # removed the SA and ignores the retransmits, so the initiator waits until it gives up,
        # long after the timeout. The set-up was measured before, so only the clean-up failed.
        record["error"] = str(e)
    if find_ike(session, conn) is not None:
        # Remove it locally, without a DELETE, so the next run starts from no IKE SA.
        try:
            for _ in session.terminate({"ike": conn, "force": "yes", "timeout": -1, "loglevel": -1}):
                pass
        except vici.exception.CommandException as e:
            record["error"] = f'{record["error"]}; force: {e}'
        record["forced"] = True
    record["terminated"] = find_ike(session, conn) is None
    return record


# --- Rekeying (scenarios S2-S5) -------------------------------------------------------------------
# s2  Child SA rekey without a key exchange          vici rekey child
# s3  Child SA rekey with a key exchange (PFS)       vici rekey child (the ESP proposal carries the KE:
#                                                    batch.sh activates the configuration with --pfs)
# s4  IKE SA rekey                                   vici rekey ike
# s5  reauthentication (new IKE SA from scratch)     vici rekey ike, reauth = yes
# Same mapping as lab/checks/rekey-check.sh (swanctl --rekey --child / --ike / --ike --reauth).
REKEY_EVENT = {"s2": "child-rekey", "s3": "child-rekey", "s4": "ike-rekey", "s5": "ike-updown"}
CHILD_KEYS = ("name", "uniqueid", "reqid", "state", "protocol", "spi-in", "spi-out", "encr-alg",
              "encr-keysize", "integ-alg", "integ-keysize", "dh-group", "esn")
IKE_KEYS = ("encr-alg", "encr-keysize", "integ-alg", "prf-alg", "dh-group",
            "ake1", "ake2", "ake3", "ake4", "ake5", "ake6", "ake7")


def snapshot(session, conn):
    """Every IKE SA of the connection with its Child SAs, as plain dicts of strings."""
    out = []
    for entry in session.list_sas({"ike": conn}):
        ike = entry.get(conn)
        if ike is None:
            continue
        children = []
        for c in ike.get("child-sas", {}).values():
            keys = [k for k in c if text(k) in CHILD_KEYS or text(k).startswith(("ake", "ke"))]
            children.append({text(k): text(c[k]) for k in keys})
        out.append({"ispi": text(ike.get("initiator-spi")), "rspi": text(ike.get("responder-spi")),
                    "state": text(ike.get("state")), "uniqueid": text(ike.get("uniqueid")),
                    "proposal": {k: text(ike[k]) for k in IKE_KEYS if k in ike},
                    "children": children})
    return out


def child_of(children, state="INSTALLED"):
    return [c for c in children if c.get("state") == state]


def rekey_done(sas, scen, old):
    """The procedure is over: one IKE SA, one INSTALLED Child SA with new SPIs, the rest only DELETED."""
    if len(sas) != 1 or sas[0]["state"] != "ESTABLISHED":
        return False
    inst = child_of(sas[0]["children"])
    if len(inst) != 1 or any(c.get("state") not in ("INSTALLED", "DELETED", "DESTROYING")
                             for c in sas[0]["children"]):
        return False
    if scen in ("s2", "s3"):
        return sas[0]["ispi"] == old["ispi"] and inst[0].get("spi-in") != old["spi_in"]
    return sas[0]["ispi"] != old["ispi"]


def esp_proposal(conn):
    """The ESP proposal of the installed Child SA as swanctl prints it, e.g. ESP:AES_GCM_16-256/CURVE_25519."""
    out = subprocess.run(["swanctl", "--list-sas", "--ike", conn], capture_output=True, text=True).stdout
    for line in out.splitlines():
        if "INSTALLED, TUNNEL" in line:
            for word in line.replace(",", " ").split():
                if word.startswith("ESP:"):
                    return word
    return None


def rekey(conn, child, scen, probe=None, lead_s=0.5, timeout_s=30.0):
    if scen not in REKEY_EVENT:
        sys.exit("scenario must be s2, s3, s4 or s5")
    vici = import_vici()
    session = vici.Session()
    rec = {"conn": conn, "child": child, "scenario": scen, "ok": False, "error": None,
           "probe_requested": probe is not None}
    sas = snapshot(session, conn)
    inst = child_of(sas[0]["children"]) if len(sas) == 1 else []
    if len(sas) != 1 or sas[0]["state"] != "ESTABLISHED" or len(inst) != 1:
        rec["error"] = f"expected one established IKE SA with one installed Child SA, found {len(sas)} SA(s)"
        return rec
    old = {"ispi": sas[0]["ispi"], "spi_in": inst[0].get("spi-in"), "spi_out": inst[0].get("spi-out")}
    rec["old"] = old

    events = []
    first_event = threading.Event()

    def listen():
        try:
            for name, data in vici.Session().listen(["ike-rekey", "child-rekey", "ike-updown"]):
                now = time.monotonic_ns()
                name = text(name)
                up = text(data.get("up")) if isinstance(data, dict) and "up" in data else None
                events.append({"event": name, "up": up, "t": now})
                if name == REKEY_EVENT[scen] and (name != "ike-updown" or up == "yes"):
                    first_event.set()
        except Exception as e:  # noqa: BLE001 - the thread must not take the run down
            events.append({"event": "listener-error", "error": str(e)})
    threading.Thread(target=listen, daemon=True).start()

    sender = None
    if probe:
        dst, port, interval = probe
        sender = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, os.path.abspath(__file__),
                                   "probe-send", dst, str(port), str(interval)],
                                  stdout=subprocess.PIPE, text=True)
    time.sleep(max(lead_s, 0.15))  # the listener is registered, the probe is flowing

    opts = {"child": child} if scen in ("s2", "s3") else {"ike": conn}
    if scen == "s5":
        opts["reauth"] = "yes"
    before = charon_stats()
    t_start = time.monotonic_ns()
    try:
        res = session.rekey(opts)
        if hasattr(res, "__next__"):
            for _ in res:
                pass
    except vici.exception.CommandException as e:
        rec["error"] = f"rekey command: {e}"
    t_cmd = time.monotonic_ns()

    t_event = t_done = None
    deadline = t_start + int(timeout_s * 1e9)
    if rec["error"] is None:
        # Events first (no polling load on charon during the procedure), polling only to see
        # the old SA go away, or as the fallback when the event never comes.
        first_event.wait(2.0)
        if first_event.is_set():
            t_event = next((e["t"] for e in events if e["event"] == REKEY_EVENT[scen]
                            and (scen != "s5" or e.get("up") == "yes")), None)
        step = 0.005 if t_event else 0.05
        while time.monotonic_ns() < deadline:
            sas = snapshot(session, conn)
            if rekey_done(sas, scen, old):
                t_done = time.monotonic_ns()
                break
            time.sleep(step)
    after = charon_stats()
    sas = snapshot(session, conn)

    time.sleep(lead_s)
    if sender is not None:
        sender.send_signal(signal.SIGTERM)
        try:
            out, _ = sender.communicate(timeout=10)
            rec["probe"] = json.loads(out.strip().splitlines()[-1]) if out.strip() else None
        except (subprocess.TimeoutExpired, ValueError):
            sender.kill()
            rec["probe"] = None

    ms = lambda t: None if t is None else (t - t_start) / 1e6  # noqa: E731
    rec["mono_start_ns"] = t_start
    rec["command_ms"] = ms(t_cmd)
    rec["event_ms"] = ms(t_event)
    rec["rekey_ms"] = ms(t_done)
    rec["events"] = [{"event": e["event"], "up": e.get("up"), "ms": ms(e["t"])} for e in events if "t" in e]
    rec["cpu_usec"] = after["cpu_usec"] - before["cpu_usec"]
    rec["rss_kb_before"] = before["rss_kb"]
    rec["rss_kb_after"] = after["rss_kb"]
    rec["hwm_kb_after"] = after["hwm_kb"]
    rec["pid"] = after["pid"]
    if before["pid"] != after["pid"]:
        rec["error"] = "charon restarted during the run"
    rec["ike_sas"] = len(sas)
    if len(sas) >= 1:
        new = sas[0]
        inst = child_of(new["children"])
        rec["new"] = {"ispi": new["ispi"], "rspi": new["rspi"], "ike_state": new["state"],
                      "proposal": new["proposal"], "children": new["children"],
                      "child_state": inst[0].get("state") if inst else None,
                      "spi_in": inst[0].get("spi-in") if inst else None,
                      "spi_out": inst[0].get("spi-out") if inst else None,
                      "child_esp": esp_proposal(conn)}
        rec["new_installed"] = len(inst) == 1
        # s4 moves the Child SA to the new IKE SA unchanged (same SPIs, RFC 7296 2.8), so only
        # the IKE SPI must change; s2/s3 replace the Child SA; s5 (reauth) replaces both.
        child_new = old["spi_in"] not in [c.get("spi-in") for c in inst]
        ike_new = new["ispi"] != old["ispi"]
        rec["old_deleted"] = {"s2": child_new, "s3": child_new, "s4": ike_new}.get(scen, child_new and ike_new)
    if t_done is None and rec["error"] is None:
        rec["error"] = f"the procedure did not finish within {timeout_s:g} s"
    rec["ok"] = rec["error"] is None and t_done is not None
    return rec


# --- ESP continuity probe -------------------------------------------------------------------------
# A steady UDP stream between the two lan namespaces, through the tunnel, during one rekey. The
# sender stamps every packet with its own monotonic clock; the receiver judges only with its own
# arrival times and the constant offset between the two clocks cancels in "delay minus the smallest
# delay seen". Both VMs run the same host clock rate, so drift over some seconds is negligible.
# This tests the requirement that rekeying shall not lead to noticeable degradation of service
# (3GPP NDS/IP profile (TS 33.210, Rel-20 draft)).
FIN = 0xFFFFFFFF


def probe_send(dst, port, interval_ms, size=32):
    stop = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.append(1))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    step = int(interval_ms * 1e6)
    t0 = time.monotonic_ns()
    seq = errors = late = 0
    while not stop:
        due = t0 + seq * step
        now = time.monotonic_ns()
        if now < due:
            time.sleep((due - now) / 1e9)
            if stop:
                break
        now = time.monotonic_ns()
        late = max(late, now - due)
        try:
            sock.sendto(struct.pack("!IQ", seq, now).ljust(size, b"\0"), (dst, port))
        except OSError:
            errors += 1
        seq += 1
    for _ in range(5):  # the end marker carries the number of packets sent; sent several times
        try:
            sock.sendto(struct.pack("!IQ", FIN, seq).ljust(size, b"\0"), (dst, port))
        except OSError:
            pass
        time.sleep(0.02)
    return {"sent": seq, "t0_ns": t0, "interval_ms": interval_ms, "send_errors": errors,
            "max_send_lateness_ms": late / 1e6}


def probe_recv(port, late_ms=20.0, idle_s=5.0, max_s=60.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(0.25)
    seen, arrivals, dups, reordered, fin = {}, [], 0, 0, None
    top = -1
    start = last = time.monotonic()
    while True:
        now = time.monotonic()
        if now - start > max_s or (arrivals and now - last > idle_s):
            break
        try:
            data, _ = sock.recvfrom(2048)
        except socket.timeout:
            continue
        t = time.monotonic_ns()
        last = time.monotonic()
        seq, value = struct.unpack("!IQ", data[:12])
        if seq == FIN:
            fin = value
            break
        if seq in seen:
            dups += 1
            continue
        if seq < top:
            reordered += 1
        top = max(top, seq)
        seen[seq] = (value, t)
        arrivals.append((t, seq))
    out = {"received": len(seen), "duplicates": dups, "reordered": reordered, "fin_sent": fin,
           "max_seq": top, "late_threshold_ms": late_ms}
    if not seen:
        return out
    delay = {s: t - sent for s, (sent, t) in seen.items()}
    base = min(delay.values())
    extra = {s: (d - base) / 1e6 for s, d in delay.items()}
    out["late"] = sum(1 for v in extra.values() if v > late_ms)
    out["max_extra_delay_ms"] = max(extra.values())
    gaps = [(b[0] - a[0], a[1], b[1]) for a, b in zip(arrivals, arrivals[1:])]
    if gaps:
        gap, after_seq, before_seq = max(gaps)
        out.update({"max_gap_ms": gap / 1e6, "max_gap_after_seq": after_seq,
                    "max_gap_before_seq": before_seq})
    total = fin if fin is not None else top + 1
    lost = [s for s in range(total) if s not in seen]
    ranges = []
    for s in lost:
        if ranges and ranges[-1][1] == s - 1:
            ranges[-1][1] = s
        else:
            ranges.append([s, s])
    out["lost_by_fin"] = len(lost)
    out["lost_ranges"] = ranges[:10]
    return out


def options(args):
    return dict(a.split("=", 1) for a in args)


def main(argv):
    if len(argv) >= 1 and argv[0] == "stats":
        out = charon_stats()
    elif len(argv) >= 3 and argv[0] == "initiate":
        out = initiate(argv[1], argv[2], int(float(options(argv[3:]).get("timeout", 30)) * 1000))
    elif len(argv) >= 2 and argv[0] == "terminate":
        out = terminate(argv[1], int(float(options(argv[2:]).get("timeout", 10)) * 1000))
    elif len(argv) >= 4 and argv[0] == "rekey":
        o = options(argv[4:])
        probe = None
        if "probe" in o:
            dst, port, interval = o["probe"].split(":")
            probe = (dst, int(port), float(interval))
        out = rekey(argv[1], argv[2], argv[3], probe, float(o.get("lead", 0.5)), float(o.get("timeout", 30)))
    elif len(argv) >= 2 and argv[0] == "probe-recv":
        o = options(argv[2:])
        out = probe_recv(int(argv[1]), float(o.get("late_ms", 20)), float(o.get("idle_s", 5)),
                         float(o.get("max_s", 60)))
    elif len(argv) == 4 and argv[0] == "probe-send":
        out = probe_send(argv[1], int(argv[2]), float(argv[3]))
    else:
        sys.exit(__doc__)
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
