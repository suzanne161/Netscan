# NetScan — Multi-threaded Python Port & Service Scanner

A lightweight, dependency-free network reconnaissance tool built from scratch in Python. NetScan performs TCP connect scans across a target host, identifies commonly-known services running on open ports, and attempts banner grabbing to reveal software/version information — a foundational technique used in the reconnaissance and scanning phases of penetration testing.

## Why I built this

Most beginner security portfolios only show *usage* of existing tools like Nmap. I wanted to understand — and demonstrate — what's actually happening under the hood of a port scanner: raw sockets, TCP handshakes, threading for performance, and banner parsing. This project sits at the intersection of my software engineering background and my transition into offensive security.

## Features

- **Multi-threaded scanning** — scans hundreds of ports concurrently instead of sequentially, dramatically reducing scan time
- **Service identification** — maps well-known ports (21, 22, 80, 443, 3306, 3389, etc.) to their typical services
- **Banner grabbing** — attempts to read service banners from open ports to reveal software/version details, which is often the first step toward identifying known vulnerabilities
- **Flexible port ranges** — supports ranges (`1-1024`) or specific lists (`22,80,443`)
- **Hostname resolution** — accepts both IP addresses and hostnames
- **Zero external dependencies** — built entirely on Python's standard library (`socket`, `threading`, `queue`)

## Usage

```bash
# Scan the default range (ports 1-1024) on a target
python3 scanner.py 192.168.1.1

# Scan specific ports
python3 scanner.py example.com -p 22,80,443

# Scan a custom range with more threads for speed
python3 scanner.py 192.168.1.1 -p 1-65535 -t 200

# Show closed ports too (verbose mode)
python3 scanner.py 192.168.1.1 -v
```

###  Output

```
C:\Users\Suzanne\Netscan>python scanner.py 127.0.0.1
============================================================
 NetScan - Python TCP Port & Service Scanner
============================================================
[!] For authorized security testing / educational use only.

Target       : 127.0.0.1 (127.0.0.1)
Ports        : 1-1024 (1024 total)
Threads      : 100
Started at   : 2026-07-06 13:25:03
------------------------------------------------------------
[OPEN]  Port 135    Service: MSRPC
[OPEN]  Port 445    Service: SMB
------------------------------------------------------------
Scan completed in 11.16 seconds.
Open ports found: 2

Summary:
  - Port 135 -> MSRPC
  - Port 445 -> SMB
============================================================
```

## How it works

1. **Target resolution** — validates the input as an IP address, or resolves a hostname via DNS
2. **Port queue** — all target ports are loaded into a thread-safe queue
3. **Worker threads** — a configurable pool of threads pulls ports from the queue and attempts a TCP `connect()` to each
4. **Banner grab** — on a successful connection, the tool attempts to read any data the service sends back (many services announce themselves immediately on connection)
5. **Reporting** — results are collected and printed in a clean summary at the end

## Roadmap / Future Improvements

- [ ] Add UDP scanning support
- [ ] Export results to JSON/CSV for reporting
- [ ] Integrate with a CVE lookup API to flag outdated/vulnerable service versions from banners
- [ ] Add basic OS fingerprinting via TTL analysis

## ⚠️ Ethical Use Disclaimer

This tool is built strictly for **educational purposes and authorized security testing**. Only run this against systems you own or have explicit written permission to test. Unauthorized port scanning of networks/systems you do not control may violate computer misuse laws in your country (e.g., the IT Act in India, the CFAA in the US). Always operate within a defined, permitted scope.

## Tech Stack

`Python 3` · `socket` · `threading` · `argparse` · `queue`

---
Built by Suzanne Ansari — CSE (AI/ML) graduate transitioning into cybersecurity/penetration testing.
