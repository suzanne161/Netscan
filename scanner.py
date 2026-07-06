#!/usr/bin/env python3
"""
NetScan - A Multi-threaded TCP Port & Service Scanner
Author: Suzanne Ansari

A lightweight network reconnaissance tool built from scratch using Python's
socket library (no external dependencies). Performs TCP connect scans,
banner grabbing, and basic service identification across a target host
or subnet.

ETHICAL USE ONLY:
This tool is intended strictly for authorized security testing, learning,
and scanning systems/networks you own or have explicit written permission
to test. Unauthorized scanning of systems you do not own or control may be
illegal in your jurisdiction. Always get permission first.
"""

import socket
import sys
import argparse
import threading
import queue
import ipaddress
from datetime import datetime

# Common ports and the services typically running on them.
# Used to give the user context on WHAT an open port likely means.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

print_lock = threading.Lock()
results = []


def grab_banner(sock):
    """Attempt to read a service banner from an open socket."""
    try:
        sock.settimeout(1.5)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else None
    except Exception:
        return None


def scan_port(target_ip, port, timeout, verbose):
    """Attempt a TCP connect scan against a single port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target_ip, port))

        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(sock)

            with print_lock:
                line = f"[OPEN]  Port {port:<6} Service: {service:<12}"
                if banner:
                    line += f" Banner: {banner[:60]}"
                print(line)
                results.append({
                    "port": port,
                    "service": service,
                    "banner": banner,
                })
        elif verbose:
            with print_lock:
                print(f"[closed] Port {port}")

        sock.close()
    except socket.error:
        pass


def worker(target_ip, timeout, verbose, q):
    while not q.empty():
        try:
            port = q.get_nowait()
        except queue.Empty:
            return
        scan_port(target_ip, port, timeout, verbose)
        q.task_done()


def parse_ports(port_range):
    """Parse a port range string like '1-1024' or '22,80,443'."""
    ports = set()
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def resolve_target(target):
    """Resolve a hostname to an IP address, or validate an existing IP."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        try:
            return socket.gethostbyname(target)
        except socket.gaierror:
            print(f"[!] Could not resolve host: {target}")
            sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="NetScan - Multi-threaded TCP port scanner for authorized security testing."
    )
    parser.add_argument("target", help="Target IP address or hostname (must be authorized)")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Port range to scan, e.g. '1-1024' or '22,80,443' (default: 1-1024)"
    )
    parser.add_argument(
        "-t", "--threads", type=int, default=100,
        help="Number of concurrent threads (default: 100)"
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Socket timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Show closed ports too (default: only shows open ports)"
    )
    args = parser.parse_args()

    print("=" * 60)
    print(" NetScan - Python TCP Port & Service Scanner")
    print("=" * 60)
    print("[!] For authorized security testing / educational use only.\n")

    target_ip = resolve_target(args.target)
    ports = parse_ports(args.ports)

    print(f"Target       : {args.target} ({target_ip})")
    print(f"Ports        : {args.ports} ({len(ports)} total)")
    print(f"Threads      : {args.threads}")
    print(f"Started at   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 60)

    start_time = datetime.now()

    q = queue.Queue()
    for port in ports:
        q.put(port)

    threads = []
    for _ in range(min(args.threads, len(ports))):
        t = threading.Thread(target=worker, args=(target_ip, args.timeout, args.verbose, q))
        t.daemon = True
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    elapsed = (datetime.now() - start_time).total_seconds()
    print("-" * 60)
    print(f"Scan completed in {elapsed:.2f} seconds.")
    print(f"Open ports found: {len(results)}")

    if results:
        print("\nSummary:")
        for r in sorted(results, key=lambda x: x["port"]):
            print(f"  - Port {r['port']} -> {r['service']}")
    print("=" * 60)


if __name__ == "__main__":
    main()
