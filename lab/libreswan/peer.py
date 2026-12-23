#!/usr/bin/env python3
import glob
import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "measure"))
import peer as probe  # noqa: E402

WHACK = "/usr/local/libexec/ipsec/whack"
CGROUP = "/sys/fs/cgroup/system.slice/ipsec.service"
GROUPS = {"DH31": "CURVE_25519", "DH19": "ECP_256", "DH20": "ECP_384"}
ESTABLISHED = {"ike": "initiator established IKE SA", "child": "initiator established Child SA"}
REKEYED = {"s2": "initiator rekeyed Child SA", "s3": "initiator rekeyed Child SA",
           "s4": "initiator rekeyed IKE SA", "s5": "initiator established Child SA"}
COMMAND = {"s2": "--rekey-child", "s3": "--rekey-child", "s4": "--rekey-ike"}
CAPTURE_ALL = 0x0003
DELETE_DELAY_S = 1.05
LAST = "/run/pqc-lsw-proposal.json"


def pluto_stats():
    cpu = {}
    with open(f"{CGROUP}/cpu.stat") as f:
        for line in f:
            key, value = line.split()
            cpu[key] = int(value)
    pid = int(subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "ipsec"],
                             capture_output=True, text=True, check=True).stdout.strip())
    mem = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            key, _, value = line.partition(":")
            if key in ("VmRSS", "VmHWM", "Threads"):
                mem[key] = int(value.split()[0])
    runtime = 0
    for path in glob.glob(f"/proc/{pid}/task/*/schedstat"):
        with open(path) as f:
            runtime += int(f.read().split()[0])
    return {"pid": pid, "cpu_usec": runtime // 1000, "cgroup_usec": cpu["usage_usec"],
            "user_usec": cpu["user_usec"], "system_usec": cpu["system_usec"],
            "rss_kb": mem["VmRSS"], "hwm_kb": mem["VmHWM"], "threads": mem["Threads"]}


def whack(*args, timeout=60):
    return subprocess.run([WHACK, *args], capture_output=True, text=True, timeout=timeout).stdout


def states(conn):
    found = {}
    for line in whack("--showstates").splitlines():
        m = re.match(r'#(\d+): "([^"]+)"\S* ([^;]+);', line)
        if m and m.group(2) == conn and " Traffic: " not in line:
            found[int(m.group(1))] = {"story": m.group(3), "line": line.strip()}
    return found


def established(sas, kind):
    want = f"established {kind} SA"
    return sorted(so for so, s in sas.items() if want in s["story"])


class SpiSniffer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(CAPTURE_ALL))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.sock.setblocking(False)

    def init_spis(self):
        spis = []
        while True:
            try:
                ip = self.sock.recv(4096)
            except BlockingIOError:
                break
            if len(ip) < 28 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            if (ip[6] & 0x1F) or ip[7]:
                continue
            ihl = (ip[0] & 0x0F) * 4
            port = int.from_bytes(ip[ihl + 2:ihl + 4], "big")
            ike = ip[ihl + 8:]
            if port == 4500:
                ike = ike[4:]
            if port not in (500, 4500) or len(ike) < 28 or ike[18] != 34 or ike[19] & 0x20:
                continue
            spi = ike[:8].hex()
            if spi not in spis:
                spis.append(spi)
        self.sock.close()
        return spis


def negotiated(line):
    m = re.search(r"\{([^}]*)\}", line)
    if not m:
        return {}
    fields = dict(p.split("=", 1) for p in m.group(1).split() if "=" in p)
    out = {"encr-alg": fields.get("cipher"), "prf-alg": fields.get("prf")}
    if "ke" in fields:
        out["dh-group"] = GROUPS.get(fields["ke"], fields["ke"])
    for i in range(1, 8):
        if f"addke{i}" in fields:
            out[f"ake{i}"] = GROUPS.get(fields[f"addke{i}"], fields[f"addke{i}"])
    return out


def run_whack(args, done, timeout_s):
    start = time.monotonic_ns()
    proc = subprocess.Popen([WHACK, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    fd = proc.stdout.fileno()
    lines, rest = [], b""
    deadline = start + int(timeout_s * 1e9)
    finished = None
    while finished is None:
        left = (deadline - time.monotonic_ns()) / 1e9
        if left <= 0:
            break
        if not select.select([fd], [], [], left)[0]:
            break
        data = os.read(fd, 65536)
        now = time.monotonic_ns()
        if not data:
            break
        rest += data
        while b"\n" in rest:
            line, rest = rest.split(b"\n", 1)
            line = line.decode(errors="replace")
            lines.append((now, line))
            if done in line and finished is None:
                finished = now
    try:
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    return start, finished, lines


def stamp(lines, needle):
    return next((t for t, line in lines if needle in line), None)


def esp_of(line, main_ke):
    m = re.search(r"xfrm=([A-Z0-9_]+)(?:-(\w+))?", line)
    if not m:
        return None
    ke = GROUPS.get(m.group(2), m.group(2)) if m.group(2) else None
    return f"ESP:{m.group(1)}" + (f"/{ke}" if ke else "")


def initiate(conn, timeout_s):
    rec = {"conn": conn, "child": conn, "ok": False, "error": None}
    if states(conn):
        rec["error"] = "an SA of this connection already exists"
        return rec
    sniffer = SpiSniffer()
    before = pluto_stats()
    start, end, lines = run_whack(["--initiate", "--name", conn], ESTABLISHED["child"], timeout_s)
    after = pluto_stats()
    spis = sniffer.init_spis()
    ms = lambda t: None if t is None else (t - start) / 1e6  # noqa: E731
    rec.update({"setup_ms": ms(end), "ike_up_ms": ms(stamp(lines, ESTABLISHED["ike"])),
                "child_up_ms": ms(end), "log": [line for _, line in lines],
                "ispi": spis[0] if spis else None, "init_spis": spis,
                "cpu_usec": after["cpu_usec"] - before["cpu_usec"],
                "cgroup_usec": after["cgroup_usec"] - before["cgroup_usec"],
                "rss_kb_before": before["rss_kb"], "rss_kb_after": after["rss_kb"],
                "hwm_kb_after": after["hwm_kb"], "pid": after["pid"]})
    if before["pid"] != after["pid"]:
        rec["error"] = "pluto restarted during the run"
    if end is None:
        rec["error"] = rec["error"] or f"not established within {timeout_s:g} s"
    if len(spis) > 1:
        rec["error"] = rec["error"] or f"{len(spis)} IKE_SA_INIT attempts"
    rec["proposal"] = next((negotiated(line) for _, line in lines if "processed IKE_SA_INIT response" in line), {})
    with open(LAST, "w") as f:
        json.dump(rec["proposal"], f)
    sas = states(conn)
    ike, child = established(sas, "IKE"), established(sas, "Child")
    rec["ike_state"] = "ESTABLISHED" if len(ike) == 1 else f"{len(ike)} established"
    rec["child_state"] = "INSTALLED" if len(child) == 1 else f"{len(child)} established"
    rec["states"] = {so: s["story"] for so, s in sas.items()}
    rec["ok"] = rec["error"] is None and len(ike) == 1 and len(child) == 1
    return rec


def terminate(conn, timeout_s):
    if not states(conn):
        return {"conn": conn, "terminated": False}
    rec = {"conn": conn, "error": None, "forced": False}
    deadline = time.monotonic() + timeout_s
    try:
        whack("--terminate", "--name", conn, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        rec["error"] = f"terminate did not return within {timeout_s:g} s"
    while states(conn) and time.monotonic() < deadline:
        time.sleep(0.05)
    left = states(conn)
    if left:
        rec["forced"] = True
        left = reset(conn)["left"]
    rec["terminated"] = not left
    return rec


def reset(conn):
    whack("--delete", "--name", conn)
    subprocess.run(["ipsec", "add", conn], capture_output=True)
    return {"conn": conn, "left": len(states(conn))}


def rekey(conn, scen, stream, lead_s, timeout_s):
    rec = {"conn": conn, "child": conn, "scenario": scen, "ok": False, "error": None,
           "probe_requested": stream is not None}
    sas = states(conn)
    ike, child = established(sas, "IKE"), established(sas, "Child")
    if len(ike) != 1 or len(child) != 1:
        rec["error"] = f"expected one IKE SA and one Child SA, found {len(ike)} and {len(child)}"
        return rec
    rec["old"] = {"ike": ike[0], "child": child[0], "ispi": None}
    sender = None
    if stream:
        dst, port, interval = stream
        sender = subprocess.Popen(["ip", "netns", "exec", "lan", sys.executable, os.path.abspath(probe.__file__),
                                   "probe-send", dst, str(port), str(interval)],
                                  stdout=subprocess.PIPE, text=True)
    time.sleep(max(lead_s, 0.15))
    sniffer = SpiSniffer()
    before = pluto_stats()
    if scen == "s5":
        args = ["--impair", f"trigger_v2_replace:{ike[0]}"]
    else:
        args = [COMMAND[scen], "--name", conn]
    start, end, lines = run_whack(args, REKEYED[scen], timeout_s if scen != "s5" else 2)
    done, polls = None, 0
    deadline = start + int(timeout_s * 1e9)
    if end is not None:
        time.sleep(DELETE_DELAY_S)
    while time.monotonic_ns() < deadline:
        now_sas = states(conn)
        polls += 1
        i, c = established(now_sas, "IKE"), established(now_sas, "Child")
        moved = {"s2": c != child, "s3": c != child, "s4": i != ike, "s5": i != ike and c != child}[scen]
        if moved and len(i) == 1 and len(c) == 1 and len(now_sas) == 2:
            done = time.monotonic_ns()
            break
        time.sleep(0.02)
    after = pluto_stats()
    spis = sniffer.init_spis()
    sas = states(conn)
    time.sleep(lead_s)
    if sender is not None:
        sender.send_signal(signal.SIGTERM)
        try:
            out, _ = sender.communicate(timeout=10)
            rec["probe"] = json.loads(out.strip().splitlines()[-1]) if out.strip() else None
        except (subprocess.TimeoutExpired, ValueError):
            sender.kill()
            rec["probe"] = None
    ms = lambda t: None if t is None else (t - start) / 1e6  # noqa: E731
    i, c = established(sas, "IKE"), established(sas, "Child")
    rec.update({"mono_start_ns": start, "event_ms": ms(end), "rekey_ms": ms(done), "polls": polls,
                "log": [line for _, line in lines],
                "cpu_usec": after["cpu_usec"] - before["cpu_usec"],
                "cgroup_usec": after["cgroup_usec"] - before["cgroup_usec"],
                "rss_kb_before": before["rss_kb"], "rss_kb_after": after["rss_kb"],
                "hwm_kb_after": after["hwm_kb"], "pid": after["pid"], "ike_sas": len(i)})
    if before["pid"] != after["pid"]:
        rec["error"] = "pluto restarted during the run"
    line = next((text for _, text in lines if REKEYED[scen] in text), "")
    with open(LAST) as f:
        unchanged = json.load(f)
    rec["new"] = {"ike": i[0] if i else None, "child": c[0] if c else None,
                  "ispi": spis[0] if spis else None, "states": {so: s["story"] for so, s in sas.items()},
                  "proposal": negotiated(line) if scen == "s4" else unchanged,
                  "child_state": "INSTALLED" if len(c) == 1 else None, "child_esp": esp_of(line, conn)}
    rec["new_installed"] = len(c) == 1
    rec["old_deleted"] = {"s4": ike[0] not in sas, "s5": ike[0] not in sas and child[0] not in sas}.get(
        scen, child[0] not in sas)
    if done is None and rec["error"] is None:
        rec["error"] = f"the procedure did not finish within {timeout_s:g} s"
    rec["ok"] = rec["error"] is None
    return rec


def main(argv):
    o = probe.options(argv[3:] if argv[:1] == ["rekey"] else argv[2:])
    timeout_s = float(o.get("timeout", 30))
    if argv[:1] == ["stats"]:
        out = pluto_stats()
    elif argv[:1] == ["initiate"]:
        out = initiate(argv[1], timeout_s)
    elif argv[:1] == ["terminate"]:
        out = terminate(argv[1], timeout_s)
    elif argv[:1] == ["rekey"]:
        stream = None
        if "probe" in o:
            dst, port, interval = o["probe"].split(":")
            stream = (dst, int(port), float(interval))
        out = rekey(argv[1], argv[2], stream, float(o.get("lead", 0.5)), timeout_s)
    elif argv[:1] == ["reset"]:
        out = reset(argv[1])
    elif argv[:1] == ["states"]:
        out = states(argv[1])
    else:
        sys.exit("usage: peer.py stats | initiate <conn> | terminate <conn> | rekey <conn> <s2|s3|s4|s5> | reset <conn> | states <conn>")
    print(json.dumps(out, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
