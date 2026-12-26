# lab/: IKEv2 test bed for ML-KEM measurements

The test bed runs on a single laptop. It has three Linux VMs (Lima, Ubuntu 24.04 arm64) and strongSwan 6.x built from source with ML-KEM support. Thesis chapter 4 describes it, and appendix A lists its configuration.

> **Status: L0–L4 validated on 2026-11-18, L5 on 2026-11-24, the L6 measurement client prototype and the L7 network profiles on 2026-12-06** (reports in [results/](../results/)). The IoT device profile (`profiles/iot-cgroup.sh`) is not yet verified.

## Topology

```
            pqc-left 10.10.1.0/24                        pqc-right 10.10.2.0/24
 ┌───────────────┐            ┌──────────────────────┐            ┌───────────────┐
 │    pqc-ini    │ .100  .200 │       pqc-wan        │ .200  .100 │   pqc-resp    │
 │  strongSwan   ├────────────┤ router: netem, MTU,  ├────────────┤  strongSwan   │
 │  netns "lan"  │            │ fragment filter,     │            │  netns "lan"  │
 │ 172.16.1.0/24 │            │ tcpdump (one clock)  │            │ 172.16.2.0/24 │
 └───────────────┘            └──────────────────────┘            └───────────────┘
 IKE and ESP:  10.10.1.100 <-> 10.10.2.100, always routed through pqc-wan
 Tunnel:       172.16.1.0/24 <-> 172.16.2.0/24 (site to site)
```

- `pqc-ini` and `pqc-resp` are clones of `pqc-base`, the VM where strongSwan is built once, so both peers run identical binaries.
- The hosts behind each gateway are network namespaces, not extra VMs.
- `pqc-wan` sits in the middle of the path. All impairment and all captures happen there.
- Addresses and versions live in [lab.env](lab.env).

## Layout

| Path | Purpose | Validated in |
|---|---|---|
| [lab.env](lab.env), [lib.sh](lib.sh) | Pinned versions, addressing, shared helpers | L0–L2 |
| [lima/](lima/) | VM templates and the host-side lifecycle script `lab.sh` | L0, L2 |
| [provision/build-strongswan.sh](provision/build-strongswan.sh) | Builds strongSwan from a pinned, checksummed tarball in `pqc-base` | L1 |
| [provision/strongswan-lab.conf](provision/strongswan-lab.conf) | Lab-only daemon settings: file log with ms timestamps, `save-keys` | L1 |
| [provision/setup-peer.sh](provision/setup-peer.sh), [provision/setup-wan.sh](provision/setup-wan.sh) | Addressing, routing, LAN namespaces, forwarding without offloads | L2 |
| [swanctl/](swanctl/) | Configuration matrix (C1–C3, P512–P1024, H512–H1024, H1024m, H768p), connection template (`render.sh`/`use.sh` options `--pfs`, `--psk`; `PQC_RETRANSMIT_*` for the retransmission timers and `PQC_FRAGMENT_SIZE` for IKE fragmentation), lab PKI | L3–L4 |
| [profiles/](profiles/) | Network profiles on `pqc-wan` (LAN, LTE-M-like, NB-IoT CE0 and CE2 from ista 2019 / Matz 2020, `MTU=` bottleneck, fragment drop; `DRY_RUN=1` prints the commands) and the IoT device profile on `pqc-ini` | L0, L7 |
| [checks/](checks/) | `link-check.sh` (L0 criteria), `build-check.sh` (L1 criteria), `tunnel-check.sh` (one configuration end to end, L3–L4), `rekey-check.sh` (one rekeying procedure S2–S5, L5), `ike-table.sh` (decodes a capture on `pqc-wan`, with the session keys if given), `profile-check.sh` (every network profile against its configured delay, rate, loss, MTU and fragment filter, L7) | L0–L7 |
| [measure/](measure/) | Measurement client for scenarios S1–S5: `batch.sh` (host; one batch of one configuration; `-s s1..s5`, `-a cert|psk`, ESP probe during rekeys, `LOSS=`/`MTU=` forwarded to `apply.sh`, `PQC_FRAGMENT_SIZE=` recorded in `batch.json`), `campaign.sh` (rounds of batches in rotated order; fragment size in the list filename), `rekey_wire.py` (on `pqc-wan`; IKE messages per SA for rekeys), `peer.py` (on a peer; VICI set-up timing, charon CPU from the service cgroup, RSS), `pcap_stats.py` (on `pqc-wan`; per-exchange times, bytes, IKE and IP fragments per IKE SA, without keys), `join.py` (host; one record per run, validity, summary) | L6 |

## Build order

All commands run on the macOS host from the repository root. `lab.sh` copies `lab/` into the VMs; run `lab/lima/lab.sh sync` after editing a script.

By hand, a configuration is activated with `sudo /opt/pqc-lab/swanctl/use.sh resp <id>` in `pqc-resp`, the same with `ini` in `pqc-ini`, then `sudo swanctl --initiate --child <id>-lan` in `pqc-ini`.

| Step | Commands | Done when |
|---|---|---|
| L0 network spike | `lab/lima/lab.sh networks`, then `base`, `peers`, `wan`; then `lab/checks/link-check.sh` | all checks PASS; report in `results/l0/` |
| L1 strongSwan | verify the release signature, pin `STRONGSWAN_SHA256` in `lab.env`; `lab/lima/lab.sh base`, then `build` | `build-check.sh` PASS (ML-KEM-512/768/1024 listed) |
| L2 VMs and routing | `lab/lima/lab.sh destroy-peers` (type `delete`), then `peers` (re-clone with strongSwan); `lab/checks/link-check.sh` again | identical binaries on both peers; `ip route get` on each peer goes via `pqc-wan` |
| L3 classical tunnel | `lab/checks/tunnel-check.sh c1` | ESTABLISHED; ESP seen on `pqc-wan`; ping and iperf3 between the namespaces |
| L4 hybrid and pure | `lab/checks/tunnel-check.sh h768`, then `p768`, `p1024` | the decoded capture shows IKE_INTERMEDIATE, the KE sizes, IKE fragments for the hybrid and IP fragments for P1024 |
| L5 rekeying | `lab/checks/rekey-check.sh <id> s2` (Child SA rekey without KE), `s3` (with KE: `use.sh ... --pfs`), `s4` (IKE SA rekey), `s5` (reauthentication); for `c1`, `p768` and `h768` | every procedure visible in the decrypted pcap: S3 and S4 of a hybrid add one IKE_FOLLOWUP_KE per additional key exchange (RFC 9370 §2.2.4); a pure ML-KEM rekey stays in one IKE-fragmented CREATE_CHILD_SA |
| L6 measurement client | `lab/lima/lab.sh sync`, then `lab/measure/batch.sh <id> [-s s1..s5] [-n 30] [<profile> ...]` | one record per run (S1) or per rekey (S2–S5) in `results/raw/<scenario>/<batch>/runs.jsonl`; the pcap totals equal those of `tunnel-check.sh` for the same configuration |

| L7 network profiles | restart `pqc-wan` once after `lab.sh net` (idle polling, see Rules), then `lab/checks/profile-check.sh` | all checks PASS; the report in `results/l7/` holds the measured RTT, rate and loss of each profile for chapter 5 |

`PQC_FRAGMENT_SIZE=<bytes>` sets `charon.fragment_size` on both peers for a batch or campaign through `zz-pqc-fragment.conf`. The value is recorded as `fragment_size` in `batch.json` and included in the campaign-list filename as `-frag<bytes>`; batch cleanup removes the drop-in, and calling `use.sh` without the variable restores the strongSwan default.

## Second implementation: Libreswan

`lab/libreswan/` repeats a subset of the campaigns with Libreswan 5.4.2 and NSS 3.129, built from verified sources because the NSS of Ubuntu 24.04 has no ML-KEM. It runs in its own VMs, cloned from `pqc-base` (same system, same lab PKI), next to the strongSwan peers and through the same `pqc-wan`.

| Step | Command |
|---|---|
| Build in `pqc-lsw` | `lab/libreswan/lsw.sh build` |
| Clone `pqc-lsw-ini` (10.10.1.110) and `pqc-lsw-resp` (10.10.2.110) | `lab/libreswan/lsw.sh peers` |
| One batch | `lab/libreswan/batch.sh <id> [-s s1..s4] [-n 30] [<profile> ...]` |
| One campaign | `lab/libreswan/campaign.sh [-r 3] [-n 100] [-s s1..s4] [-c "<id> ..."] [<profile> ...]` |

The records go to `results/raw/libreswan/<scenario>/` in the format of `lab/measure/join.py`. The default build of Libreswan leaves out ML-KEM-512, so `p512` and `h512` do not run. `PQC_RETRANSMIT_TIMEOUT=<s>` sets the first retransmission (default 0.5 s). The CPU time is that of the pluto process without its updown scripts.

## Rules

- **Lab only.** The keys, the PKI and the `save-keys` plugin, which writes session keys to disk for Wireshark, must never be used on a real gateway.
- **Generated material stays out of git.** The lab PKI is generated inside the VMs (`/var/lib/pqc-lab/pki`). Raw results go under `results/raw/`, which is ignored.
- **Lab VMs only.** The scripts touch only VMs whose names start with `pqc-`. During measurement runs, stop every other VM and every heavy host process.
- **Pin and record versions.** Every version change is a commit to `lab.env` and a line in chapter 4. The OS packages do not change by themselves: `provision/freeze-packages.sh` (run by `lab.sh base` and the setup scripts) masks the apt timers and turns unattended-upgrades off, which is acceptable only because the lab is isolated. Every report header lists the kernel and the relevant package versions of each VM, and warns when the two peers differ. Upgrade by hand, between campaigns.
- **Clocks.** NTP gets no answer through the `user-v2` networks, and a VM's clock stands still while the host sleeps. `lab/lima/lab.sh clock` sets every lab VM from the host clock; `tunnel-check.sh` does it before each run. Durations never mix clocks: they come from one pcap or one client.
- **Network state.** The lab addresses, the routes via `pqc-wan` and the blackhole routes are also written as systemd-networkd drop-ins (`/etc/systemd/network/10-netplan-<if>.network.d/50-pqc-lab.conf`), so a restart of networkd keeps them. Without the drop-ins, networkd drops them as foreign on every restart; unattended-upgrades restarted it on 2026-11-19. `tunnel-check.sh` and `link-check.sh` first run `lab/lima/lab.sh net-check` and refuse to start without that state, because a run on a broken path still writes a plausible report. After a VM reboot, `lab/lima/lab.sh net` restores the state, including the namespaces.
- **Router timing.** An idle vCPU halts, and the hypervisor wakes it up late: with `pqc-wan` idle, netem added 2–9 ms per direction to the configured delay (`ltem` 107 ms instead of 100), and the LAN RTT at 0.2 s intervals was 1.5 ms instead of 0.25 ms. `setup-wan.sh` therefore boots `pqc-wan` with `nohlt` (the idle loop polls), and `net-check` refuses to run without it. This keeps one host core busy. The peers stay as they are: polling there did not change S1 on LAN or `ltem` and kept four more host cores busy.
- **Wireshark elsewhere.** The key files from `/var/lib/pqc-lab/wireshark` work in Wireshark 4.x after two adjustments, which `ike-table.sh` makes itself: AES-GCM entries in `esp_sa` need `NULL` authentication and the ICV length in the name, and with RFC 9370 the IKE table holds one line per key generation for the same SPIs, while Wireshark uses one line per SPI pair.
