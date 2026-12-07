#!/usr/bin/env python3
"""
Unit tests for Authorized Local Port & Service Inspector.
Verifies strict loopback safety guardrails, port parsing, timeout handling,
and open-port detection against local ephemeral TCP servers.
"""

import io
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import port_inspector


class TestSafetyGuardrail(unittest.TestCase):
    """Ensure external IPs, non-loopback IPs, and external domains are strictly blocked."""

    def test_allows_loopback_only(self):
        self.assertEqual(port_inspector.validate_target("127.0.0.1"), "127.0.0.1")
        self.assertEqual(port_inspector.validate_target("localhost"), "127.0.0.1")
        self.assertEqual(port_inspector.validate_target(" LOCALHOST "), "127.0.0.1")

    def test_blocks_external_ips_and_domains(self):
        blocked_targets = [
            "8.8.8.8",
            "1.1.1.1",
            "192.168.1.1",
            "10.0.0.5",
            "0.0.0.0",
            "127.0.0.2",
            "::1",
            "example.com",
            "scanme.nmap.org",
            "",
        ]
        for target in blocked_targets:
            with self.subTest(target=target):
                with self.assertRaises(port_inspector.UnauthorizedTargetError):
                    port_inspector.validate_target(target)

    def test_cli_blocks_external_target_with_exit_code_2(self):
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = port_inspector.main(["--target", "8.8.8.8", "--ports", "80"])
        self.assertEqual(rc, 2)
        self.assertIn("SECURITY GUARDRAIL BLOCKED", err_buf.getvalue())


class TestPortParsingAndServices(unittest.TestCase):
    """Validate port range parsing and service name lookup."""

    def test_parse_ports_valid(self):
        self.assertEqual(port_inspector.parse_ports("80,22,443"), [22, 80, 443])
        self.assertEqual(port_inspector.parse_ports("8000-8003,8002"), [8000, 8001, 8002, 8003])

    def test_parse_ports_invalid(self):
        for bad in ["", "0", "65536", "100-50", "abc", "80-abc"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    port_inspector.parse_ports(bad)

    def test_identify_service(self):
        self.assertEqual(port_inspector.identify_service(80), "HTTP")
        self.assertEqual(port_inspector.identify_service(443), "HTTPS")
        self.assertEqual(port_inspector.identify_service(22), "SSH")


class TestSocketInspectionAndTimeouts(unittest.TestCase):
    """Test real local TCP server detection and graceful timeout handling."""

    def test_timeout_handled_gracefully(self):
        mock_sock = MagicMock()
        mock_sock.__enter__.return_value = mock_sock
        mock_sock.connect_ex.side_effect = socket.timeout("timed out")

        with patch("port_inspector.socket.socket", return_value=mock_sock):
            result = port_inspector.scan_port("127.0.0.1", 9999, timeout=0.05)

        self.assertEqual(result.state, "TIMEOUT")
        self.assertEqual(result.protocol, "TCP")
        self.assertEqual(result.service, "-")

    def test_detects_live_local_tcp_service_and_writes_log(self):
        # Bind two ephemeral sockets on 127.0.0.1: keep one listening, close the other.
        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(5)
        open_port = server_sock.getsockname()[1]

        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = closed_sock.getsockname()[1]
        closed_sock.close()

        stop_event = threading.Event()

        def accept_loop():
            server_sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = server_sock.accept()
                    conn.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        thread = threading.Thread(target=accept_loop, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                log_file = Path(tmpdir) / "scan.log"
                out_buf = io.StringIO()
                with redirect_stdout(out_buf):
                    rc = port_inspector.main(
                        [
                            "--target",
                            "127.0.0.1",
                            "--ports",
                            f"{open_port},{closed_port}",
                            "--timeout",
                            "0.2",
                            "--show-closed",
                            "--log-file",
                            str(log_file),
                        ]
                    )
                self.assertEqual(rc, 0)
                output = out_buf.getvalue()
                self.assertIn(str(open_port), output)
                self.assertIn(f"{open_port:<8} TCP        OPEN", output)
                self.assertIn("Summary         : 1 OPEN |", output)
                self.assertNotIn(f"{closed_port:<8} TCP        OPEN", output)
                self.assertTrue(log_file.is_file())
        finally:
            stop_event.set()
            server_sock.close()
            thread.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main()
