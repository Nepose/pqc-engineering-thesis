#!/usr/bin/env python3
"""Measurement client on a peer (step L6). Run as root inside pqc-ini or pqc-resp.

  peer.py stats                       charon's CPU time and memory, as one JSON line
  peer.py initiate <conn> <child>     one IKE SA + CHILD_SA set-up through VICI, as one JSON line
  peer.py terminate <conn>            tear the IKE SA down and wait until it is gone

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
import subprocess
import sys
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
    for _ in session.terminate({"ike": conn, "timeout": timeout_ms, "loglevel": -1}):
        pass
    return {"conn": conn, "terminated": find_ike(session, conn) is None}


def main(argv):
    if len(argv) >= 1 and argv[0] == "stats":
        out = charon_stats()
    elif len(argv) == 3 and argv[0] == "initiate":
        out = initiate(argv[1], argv[2])
    elif len(argv) == 2 and argv[0] == "terminate":
        out = terminate(argv[1])
    else:
        sys.exit(__doc__)
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
