#!/usr/bin/env python3
"""
Authorized Local Port & Service Inspector
=========================================
CodeNova Cybersecurity Internship (Batch 02) — Task 2

A defensive network socket inspection tool designed strictly for auditing
open TCP ports and active services on the local loopback interface (127.0.0.1).

Safety Guardrail:
    Execution against external IP addresses, private LAN ranges, or external
    domain names is strictly blocked prior to any socket creation.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import socket
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence

ALLOWED_HOST = "127.0.0.1"
DEFAULT_TIMEOUT = 0.5
DEFAULT_WORKERS = 50
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    587, 993, 995, 1433, 1521, 3306, 3389, 5000, 5432, 6379,
    8000, 8080, 8443, 8888, 9000, 27017,
)

# Curated service map for predictable cross-platform labels, falling back to socket.getservbyport.
COMMON_SERVICES: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS-RPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    3000: "Dev-Web-Server",
    3306: "MySQL",
    3389: "RDP",
    5000: "HTTP-Flask/Dev",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    8888: "HTTP-Jupyter/Alt",
    9000: "Sonar/Service",
    27017: "MongoDB",
}


class UnauthorizedTargetError(ValueError):
    """Raised when a target violates the strict loopback-only safety guardrail."""


@dataclass(frozen=True)
class PortScanResult:
    """Structured result for a single TCP port inspection."""

    port: int
    protocol: str
    state: str
    service: str
    latency_ms: float


def validate_target(target: str) -> str:
    """
    Enforce the strict loopback-only safety boundary.

    Only '127.0.0.1' (or 'localhost', normalized strictly to '127.0.0.1') is permitted.
    Any external IP, non-loopback address, or external domain raises UnauthorizedTargetError
    before any network resolution or socket call occurs.
    """
    cleaned = target.strip().lower()
    if not cleaned:
        raise UnauthorizedTargetError("Target address cannot be empty.")

    if cleaned == "localhost":
        return ALLOWED_HOST

    try:
        parsed_ip = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise UnauthorizedTargetError(
            f"SECURITY GUARDRAIL BLOCKED: External or unauthorized domain '{target}' is prohibited. "
            f"Only loopback target '{ALLOWED_HOST}' (localhost) is allowed."
        ) from exc

    if parsed_ip != ipaddress.IPv4Address(ALLOWED_HOST):
        raise UnauthorizedTargetError(
            f"SECURITY GUARDRAIL BLOCKED: Target IP '{target}' is not '{ALLOWED_HOST}'. "
            "Scanning external or non-loopback addresses is strictly prohibited."
        )

    return ALLOWED_HOST


def parse_ports(port_spec: str) -> List[int]:
    """
    Parse a port specification such as '22,80,443,8000-8010' into sorted unique ports.
    """
    if not port_spec or not port_spec.strip():
        raise ValueError("Port specification cannot be empty.")

    ports: set[int] = set()
    for token in port_spec.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValueError(f"Invalid port range syntax: '{part}'. Expected e.g. '8000-8100'.")
            start, end = int(bounds[0]), int(bounds[1])
            if start < 1 or end > 65535 or start > end:
                raise ValueError(
                    f"Invalid port range '{part}'. Ports must satisfy 1 <= start <= end <= 65535."
                )
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid port number: '{part}'.")
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Port {port} out of valid range (1-65535).")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def identify_service(port: int) -> str:
    """Identify the standard service label associated with a TCP port."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


def scan_port(target: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> PortScanResult:
    """
    Attempt a defensive TCP connect probe on a single port on 127.0.0.1.

    Handles timeouts and socket errors gracefully without raising uncaught exceptions.
    """
    safe_target = validate_target(target)
    start_time = time.perf_counter()
    state = "CLOSED"

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            code = sock.connect_ex((safe_target, port))
            if code == 0:
                state = "OPEN"
            elif code in (11, 10035, 10060, 110):  # EAGAIN / WSAEWOULDBLOCK / WSAETIMEDOUT / ETIMEDOUT
                state = "TIMEOUT"
            else:
                state = "CLOSED"
    except (socket.timeout, TimeoutError):
        state = "TIMEOUT"
    except OSError:
        state = "CLOSED"

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    service = identify_service(port) if state == "OPEN" else "-"
    return PortScanResult(
        port=port,
        protocol="TCP",
        state=state,
        service=service,
        latency_ms=round(elapsed_ms, 2),
    )


def inspect_ports(
    target: str,
    ports: Sequence[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
) -> List[PortScanResult]:
    """
    Concurrently inspect the requested ports on the validated loopback target.
    """
    safe_target = validate_target(target)
    if timeout <= 0:
        raise ValueError("Timeout must be greater than 0 seconds.")
    if workers < 1:
        raise ValueError("Worker thread count must be at least 1.")

    results: List[PortScanResult] = []
    max_workers = min(workers, max(1, len(ports)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(scan_port, safe_target, port, timeout) for port in ports]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda r: r.port)
    return results


def format_report(
    target: str,
    results: Sequence[PortScanResult],
    timeout: float,
    duration_sec: float,
    show_closed: bool = False,
) -> str:
    """Format scan findings into a clean, readable tabular summary."""
    open_results = [r for r in results if r.state == "OPEN"]
    timeout_results = [r for r in results if r.state == "TIMEOUT"]
    closed_count = sum(1 for r in results if r.state == "CLOSED")
    displayed = list(results) if show_closed else open_results

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "======================================================================",
        "  AUTHORIZED LOCAL PORT & SERVICE INSPECTOR (LOOPBACK-ONLY MODE)",
        "======================================================================",
        f"  Timestamp       : {timestamp}",
        f"  Target Host     : {target} (Verified Loopback Guardrail)",
        f"  Ports Inspected : {len(results)}",
        f"  Socket Timeout  : {timeout:.2f}s",
        f"  Scan Duration   : {duration_sec:.3f}s",
        f"  Summary         : {len(open_results)} OPEN | {closed_count} CLOSED | {len(timeout_results)} TIMEOUT",
        "----------------------------------------------------------------------",
    ]

    if not displayed:
        lines.append("  No open TCP ports detected in the specified range.")
    else:
        header = f"  {'PORT':<8} {'PROTOCOL':<10} {'STATE':<10} {'SERVICE':<22} {'LATENCY':>9}"
        sep = f"  {'-' * 6}   {'-' * 8}   {'-' * 8}   {'-' * 20}   {'-' * 9}"
        lines.append(header)
        lines.append(sep)
        for item in displayed:
            lines.append(
                f"  {item.port:<8} {item.protocol:<10} {item.state:<10} {item.service:<22} {item.latency_ms:>7.2f}ms"
            )

    lines.append("======================================================================")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with defensive defaults and examples."""
    epilog = """
Examples:
  python port_inspector.py --ports 1-1024
  python port_inspector.py --ports 22,80,443,8000-8100 --timeout 0.3
  python port_inspector.py --common --log-file logs/execution_log.txt
  python port_inspector.py --target 8.8.8.8 --ports 80   # Blocked by safety guardrail
"""
    parser = argparse.ArgumentParser(
        prog="port_inspector.py",
        description="Defensive localhost-only TCP port and service inspector.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-t",
        "--target",
        default=ALLOWED_HOST,
        help=f"Target host (strictly restricted to {ALLOWED_HOST} / localhost; default: {ALLOWED_HOST})",
    )
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Port(s) or range(s) to scan, e.g. '22,80,443,8000-8080' (default: 1-1024)",
    )
    port_group.add_argument(
        "--common",
        action="store_true",
        help="Scan curated list of common service ports",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Socket connection timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Concurrent worker threads (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="Include closed/timed-out ports in the output table",
    )
    parser.add_argument(
        "--log-file",
        default=None,
        help="Optional path to save the formatted execution report",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        safe_target = validate_target(args.target)
        if args.common:
            ports = list(COMMON_PORTS)
        elif args.ports is not None:
            ports = parse_ports(args.ports)
        else:
            ports = list(range(1, 1025))

        started = time.perf_counter()
        results = inspect_ports(
            target=safe_target,
            ports=ports,
            timeout=args.timeout,
            workers=args.workers,
        )
        duration = time.perf_counter() - started
    except UnauthorizedTargetError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    report = format_report(
        target=safe_target,
        results=results,
        timeout=args.timeout,
        duration_sec=duration,
        show_closed=args.show_closed,
    )
    print(report)

    if args.log_file:
        log_path = Path(args.log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(report + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
