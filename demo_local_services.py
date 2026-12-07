#!/usr/bin/env python3
"""
Local Test Services Demo Runner
===============================
Starts temporary TCP listeners strictly on 127.0.0.1, executes
`port_inspector.py` against them, demonstrates the external-target
safety guardrail, and saves the terminal execution log to
`logs/execution_log.txt`.
"""

from __future__ import annotations

import io
import socket
import threading
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import List, Tuple

import port_inspector


def _start_test_listener(preferred_port: int) -> Tuple[socket.socket, int]:
    """Bind a TCP listener on 127.0.0.1, falling back to an ephemeral port if busy."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", preferred_port))
    except OSError:
        sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    return sock, sock.getsockname()[1]


def main() -> int:
    preferred_ports = [8000, 8080, 3000]
    servers: List[socket.socket] = []
    bound_ports: List[int] = []
    stop_event = threading.Event()

    def serve(srv: socket.socket) -> None:
        srv.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    threads: List[threading.Thread] = []
    try:
        for p in preferred_ports:
            srv, actual_port = _start_test_listener(p)
            servers.append(srv)
            bound_ports.append(actual_port)
            t = threading.Thread(target=serve, args=(srv,), daemon=True)
            t.start()
            threads.append(t)

        # Include a few closed ports around the first bound port for demonstration
        sample_ports = sorted(set(bound_ports + [bound_ports[0] + 1, bound_ports[0] + 2]))
        port_arg = ",".join(str(p) for p in sample_ports)

        log_chunks: List[str] = []

        # 1. Authorized loopback scan
        cmd_1 = f"python port_inspector.py --target 127.0.0.1 --ports {port_arg} --timeout 0.3 --show-closed"
        out_1 = io.StringIO()
        with redirect_stdout(out_1):
            rc_1 = port_inspector.main(
                ["--target", "127.0.0.1", "--ports", port_arg, "--timeout", "0.3", "--show-closed"]
            )
        log_chunks.append(f"$ {cmd_1}\n{out_1.getvalue().rstrip()}\n[Exit Code: {rc_1}]\n")

        # 2. Safety guardrail test against external IP
        cmd_2 = "python port_inspector.py --target 8.8.8.8 --ports 80,443"
        err_2 = io.StringIO()
        with redirect_stderr(err_2):
            rc_2 = port_inspector.main(["--target", "8.8.8.8", "--ports", "80,443"])
        log_chunks.append(f"$ {cmd_2}\n{err_2.getvalue().rstrip()}\n[Exit Code: {rc_2}]\n")

        # 3. Safety guardrail test against external domain
        cmd_3 = "python port_inspector.py --target example.com --ports 80"
        err_3 = io.StringIO()
        with redirect_stderr(err_3):
            rc_3 = port_inspector.main(["--target", "example.com", "--ports", "80"])
        log_chunks.append(f"$ {cmd_3}\n{err_3.getvalue().rstrip()}\n[Exit Code: {rc_3}]\n")

        full_log = "\n".join(log_chunks)
        log_path = Path(__file__).resolve().parent / "logs" / "execution_log.txt"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(full_log, encoding="utf-8")
        print(full_log)
        return 0
    finally:
        stop_event.set()
        for srv in servers:
            srv.close()
        for t in threads:
            t.join(timeout=1.0)


if __name__ == "__main__":
    raise SystemExit(main())
