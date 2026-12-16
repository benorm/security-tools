# ids

> An IDS (`ids.py`) that detects network scans and web probing, and a reactive IPS
> (`ips.py`) that reads its alerts and blocks the attacker with iptables.
> Attacking with [netscan](../netscan) and detecting and blocking with this tool,
> the project implements both sides: attack and detection.

English | [한국어](./README.md)

---

## Overview

The earlier scanners were on the attacking side. This project looks at the same
attacks from the **receiving side**. By building it, I checked what traces the
SYN, UDP and ARP packets from netscan and the requests from web probing tools
such as dirb actually leave, how far those traces alone can tell an attack apart,
and which detections are safe to act on by blocking.

```
                  ┌─ original → iptables (INPUT / DOCKER-USER → IPS-BLOCK) → service
packet arrives ───┤                     ↑ adds rule
                  └─ copy ────→ ids.py → alert log (JSON Lines) → ips.py
```

- **ids.py** looks at a **copy** of each packet and writes alerts. It never touches the traffic
- **ips.py** reads that alert log and inserts block rules (the fail2ban approach). The two
  programs do not import each other; they are connected **only through the log file**
- The original packet does not wait for the IDS. Blocking therefore applies **from the next packet** (reactive)

---

## Features

### Detection rules (ids.py)

| sid | Alert | Condition (defaults) |
|---|---|---|
| 1000001 | TCP port scan | SYNs to 15 distinct destination ports within 10 s |
| 1000002 | UDP port scan | 15 distinct destination ports within 10 s |
| 1000003 | ARP sweep | ARP requests for 15 distinct IPs within 10 s |
| 1000004–6 | Slow TCP / UDP / ARP | 20 distinct targets within 60 s (skipped for sources that already got a fast alert) |
| 1000007 | Web probe | Signal score of 10 or more within 60 s (below) |

Web probe signals (anomaly scoring, as in OWASP CRS):

| Signal | Points | Meaning |
|---|---|---|
| recon | 10 | An HTTP request within 60 s from a source that got a scan alert (reconnaissance → probing) |
| scanner_path | 5 | A path scanners look for: `.env`, `.git/`, `.htpasswd`, `phpmyadmin`, etc. The same path counts once per window |
| client_error | 1 | A 4xx response from the server. Scored to the receiver of the response (the requester), every time |

- The same alert for the same source is raised once per time window
- Alerts go to the screen and to a **JSON Lines** log with fields similar to Suricata's `eve.json` (`-l`)

### Blocking (ips.py)

- **Blocks on web probe alerts (1000007) only**. Scan and ARP alerts are logged, not blocked (see [Design decisions](#design-decisions))
- Collects block rules in one dedicated chain, `IPS-BLOCK`, jumped to from the top of `INPUT` (host) and `DOCKER-USER` (Docker containers)
- Unblocks automatically after the ban time (default 600 s)
- Allowlist file for IPs and ranges that must never be blocked, such as the gateway or the admin PC. `127.0.0.0/8` and the host's own IPs are always allowed
- Removes all its rules on exit (Ctrl+C, `kill`, closing the terminal) and cleans up rules left by an abnormal exit on the next start

---

## Installation and usage

### Requirements

- Linux (tested on Ubuntu), root privileges (packet capture, iptables)
- Python 3, Scapy (`sudo apt install python3-scapy`, tested with 2.5.0)
- iptables (ips.py), `jq` (for reading logs, optional)

### Examples

```bash
# Terminal 1: detection, alerts written as JSON Lines
sudo python3 ids/ids.py -i eth0 -l ~/ids-alerts.jsonl

# Terminal 2: blocking, reads the same log file (start order does not matter)
cp ids/allowlist.example.txt ids/allowlist.txt   # put real IPs here (not committed)
sudo python3 ids/ips.py -l ~/ids-alerts.jsonl -a ids/allowlist.txt

# Show the iptables commands without changing anything
sudo python3 ids/ips.py --dry-run -l ~/ids-alerts.jsonl

# Check for leftover rules / clean up after an abnormal exit
sudo iptables -S | grep IPS-BLOCK
sudo python3 ids/ips.py --flush

# Read the alert log
jq -r '[.timestamp, .src_ip, .alert.signature] | @tsv' ~/ids-alerts.jsonl
```

### Options: ids.py

| Option | Default | Description |
|---|---|---|
| `-i, --iface` | (required) | Interface to monitor |
| `-f, --filter` | SYN + HTTP requests/responses + UDP + ARP | BPF capture filter |
| `-w, --window` / `-T, --threshold` | 10 s / 15 | Fast scan time window / number of distinct targets |
| `--slow-window` / `--slow-threshold` | 60 s / 20 | Slow scan |
| `--score-window` / `--score-threshold` | 60 s / 10 points | Web probe scoring |
| `-l, --log` | none | File to append alerts to as JSON Lines |
| `-v, --verbose` | off | Print every packet that the rules look at |

### Options: ips.py

| Option | Default | Description |
|---|---|---|
| `-l, --log` | (required, except with `--flush`) | Alert log to read (same file as ids.py `-l`) |
| `-b, --ban-time` | 600 s | How long a block lasts |
| `-a, --allowlist` | none | Allowlist file: one IP or range per line, `#` comments. Read once at start |
| `--flush` | | Remove the `IPS-BLOCK` chain and its jumps, then exit (no monitoring) |
| `--dry-run` | | Print iptables commands instead of running them |

---

## How it works

### 1. Capture: a copy, filtered by BPF

`sniff()` opens an AF_PACKET socket and the kernel hands it a **copy** of every packet.
The original continues to the service, so the IDS never slows down or blocks traffic.
Lifting every packet into Python would let the callback fall behind and drop packets,
so a **BPF filter** inside the kernel selects only what the rules need.

- TCP: SYN only (`tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn`), excluding SYN-ACK replies
- HTTP: selected by the first 4 bytes of the TCP payload. `(tcp[12] & 0xf0) >> 2` is the TCP
  header length, and the 4 bytes at that offset are compared with `GET `, `HEAD`, `POST`, …
  or `HTTP` (responses)

AF_PACKET copies **before** netfilter. The IDS therefore sees the original destination
before Docker's DNAT, and keeps seeing SYNs from an IP that iptables is blocking.

### 2. Scan detection: per-source time windows

Each source has a deque of `(time, target)` records; records that leave the window are
dropped from the front. An alert fires when the number of **distinct targets** in the window
reaches the threshold. The target is the port for TCP and UDP, and the requested IP for ARP
(TCP 22 and UDP 22 are counted by separate rules).

Sending one port per second never fills 15 targets in a 10 s window, so it evades the fast
rule. A separate slow rule with a long window (60 s / 20) covers this. Filling 20 targets takes
`(20 − 1) × interval` seconds, so intervals up to about **3.16 s** are caught. A source that
already got a fast alert for the same attack does not get a slow alert as well.

### 3. Web probing: anomaly scoring

Tools like dirb open one connection with a single SYN and send thousands of requests over it
(keep-alive). A rule that counts ports will never see them. Judging on a single signal, on
the other hand, turns every false positive into an alert (and a block). So each signal has
points, and an alert fires when a source's total within 60 s reaches 10.

The points answer one question: "Seeing **only** this signal, am I sure it is an attack?"
A request right after a scan is enough on its own (10), two scanner paths are enough (5),
and 404s must pile up because normal users get them too (1). A 404 cannot be known from the
request, so it is caught in the **response**, and the points go to the response's destination
(the requester).

### 4. Alert log: JSON Lines

Each alert is one line of JSON. The fields follow Suricata's `eve.json` (`timestamp`,
`src_ip`, `alert.signature_id`, …). Score alerts keep every contributing signal in
`score.signals`. Lines are flushed to disk immediately (`buffering=1`), so `tail -f`, `jq`
and ips.py read them right away.

### 5. Reactive blocking: ips.py

```
start   reuse IPS-BLOCK after flushing it if it was left behind, otherwise create it
        insert -j IPS-BLOCK at position 1 of INPUT and DOCKER-USER (once only)
loop    read new lines from the end of the log → decide → iptables -A IPS-BLOCK -s <IP> -j DROP
        with no new line, sleep 0.05 s and remove rules whose ban time has passed
exit    delete the jumps → flush the chain (-F) → delete the chain (-X)
```

- **Decision order**: is it an alert → is the sid 1000007 → is it IPv4 → is it allowlisted → is it already blocked
- **Jumps from two chains**: port 80 is a Docker container, so its packets go through `FORWARD`
  after DNAT. A rule only in `INPUT` would not stop web requests, so there is also a jump in
  `DOCKER-USER`, the chain Docker leaves empty for users
- **Position 1**: iptables checks rules top-down and stops at the first matching ACCEPT or DROP.
  If a rule such as "accept `ESTABLISHED`" came first, a keep-alive connection would keep passing
- **Guaranteed cleanup**: Ctrl+C raises an exception; `kill` (SIGTERM) and closing the terminal
  (SIGHUP) are turned into exceptions by a signal handler, so `finally` cleans up. `kill -9`
  leaves no chance to clean up, so the next start flushes the leftover chain (fail2ban's
  dedicated chain approach)

---

## Design decisions

- **Engine separate from the UI**: the IDS is a CLI engine that only writes logs; displaying
  them is the job of tools that read logs (`jq`, Grafana, …). Snort, Suricata and Zeek are built
  the same way. A web UI inside the engine would mean a web server running as root and a callback
  slowed by rendering, which drops packets
- **Alert broadly, block only when sure**: TCP SYN, UDP and ARP are sent without a connection,
  so the source IP can be spoofed. Blocking on those alerts would let an attacker scan with the
  gateway's IP and make us block our own gateway. An HTTP request can only be sent after the
  3-way handshake, so its source is real. That is why only web probe alerts lead to a block.
  ARP is below IP and cannot be blocked with iptables anyway
- **IDS and IPS connected only by the log**: ips.py is a separate process, so the blocking policy
  (which alerts, how long, allowlist) changes without touching ids.py, and stopping the IPS leaves
  a detection-only setup. The cost is the delay of going through the log (up to 0.05 s)
- **Alert threshold = block threshold**: a score alert already requires several signals, so one
  alert means one block. A separate block threshold can be added later if needed
- **Allowlist in a file, real IPs never committed**: it lists what must not be blocked for
  structural reasons (the gateway) and for operational ones (the admin PC). Allowing a whole
  range would also allow an attacker in that range. The repository only holds
  `allowlist.example.txt`
- **No option to keep rules on exit**: once the IPS stops, nothing is left to lift the block,
  so any remaining block would become permanent

---

## Comparison with Snort, Suricata and fail2ban

| Topic | ids / ips | Snort, Suricata | fail2ban |
|---|---|---|---|
| Input | Packet copies (AF_PACKET + BPF) | Packets (IDS mode) or inline (NFQUEUE, AF_PACKET IPS mode) | Service log files |
| Rules | Python code (time windows, scoring) | Signature language + protocol parsers | Regex filters + failure counts |
| Blocking | Alert log → iptables (reactive) | `alert`/`drop`/`reject` per rule (from the first packet when inline) | Log → iptables (reactive) |
| Alert format | JSON Lines (similar to `eve.json`) | `eve.json` | Its own log |
| Repeat offenders | Same ban time again | Depends on rules | Longer bans with `bantime.increment` |

---

## Verification

For each feature, completion criteria were defined first (the spec), then checked one by one
in a real environment. Environment: Kali (attacker) → Ubuntu (target + IDS/IPS, web server in a
Docker container) on VMware. Attack tools: [netscan](../netscan), dirb, `nc`, Scapy.

| Feature | Checked | Result |
|---|---|---|
| TCP scan | netscan `-p 1-100` | One alert at the 15th distinct port, duplicates suppressed |
| UDP scan | netscan default (1 s interval) | Evades the fast rule → the reason for the slow rule |
| ARP sweep | netscan `/24 --arp` | Alert at the 15th of 253 requests (sent in 33 ms) |
| Slow scan | 2 s / 4 s intervals (TCP, UDP, ARP each) | Caught / not caught (around the computed limit of about 3.16 s) |
| Web probe (no scan) | `/` ×3, `/.env` ×1 and ×3, `/.env` + `/.git/config`, 10 × 404, dirb | Alerts 0 / 0 / 1 / 1 / 1 (dirb at its 9th request) |
| IPS block | dirb | Alert → block in **2–46 ms**, later requests dropped |
| What is blocked | TCP and UDP scan alerts | Not blocked |
| Allowlist | Attacker IP allowed temporarily | Alert only, dirb finished all 4,612 requests |
| Unblock | `--ban-time 60` | Unblocked after 60 s; as the attack continued, a new alert re-blocked it in 42 ms |
| Cleanup | Ctrl+C / restart after `kill -9` | No trace of `IPS-BLOCK` / leftover rules cleaned at start |

Changed during testing: with a 0.2 s wait for new lines in ips.py, alert → block took 68 ms
and about 70 dirb requests got through. Lowering it to 0.05 s cut the worst-case delay from
200 ms to 50 ms.

---

## Limitations and future work

- **No HTTPS (443)**: encryption hides paths and status codes. In practice a WAF in front of
  the web server, after TLS termination, does this inspection
- **The gap in reactive blocking**: the request that triggered the alert, and requests between
  the alert and the block (up to 0.05 s), get through. Blocking from the first packet needs an
  inline design (NFQUEUE), but then traffic stops whenever the IPS stops
- **No escalation for repeat offenders**: if the attack continues after an unblock, a new alert
  (about 10 requests) plus the delay gets through before the next block. Longer bans
  (fail2ban's `bantime.increment`) are not implemented
- **The block list lives in memory**: restarting after `kill -9` lifts blocks that were active
- **IPv4 only**: handles iptables only (no ip6tables or nftables)
- **No cap on per-source records**: records of seen sources are never removed, so a flood of
  spoofed sources keeps growing memory
- **"One scan" means source + time**: splitting a scan more slowly than the windows (beyond the
  slow limit) goes undetected
- **Allowlist changes need a restart**

---

## License

Licensed under **GPL v2** per this repository's policy. (See the top-level [LICENSE](../LICENSE).)

## Disclaimer

This tool is intended for learning and for **testing systems you own or are
authorized to test**. ips.py changes iptables rules, so on a remote server put
your management IP in the allowlist first.

---

**Author**: Benorm
