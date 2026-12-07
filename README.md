# Authorized Local Port & Service Inspector

> **CodeNova Cybersecurity Internship (Batch 02) — Task 2**  
> A defensive Python network socket inspection tool built strictly for auditing open TCP ports and active services on the local loopback interface (`127.0.0.1`).

---

## Features

- **Strict Loopback Safety Guardrail**: Validates the target before creating any socket—strictly permitting only `127.0.0.1` (or `localhost`, normalized to `127.0.0.1`). Any external IP, private LAN address, or external domain name is blocked immediately with exit code `2`.
- **Flexible Port Selection**: Supports single ports, ranges (`1-1024`), mixed specifications (`22,80,443,8000-8100`), or `--common` preset ports.
- **Standard Service Identification**: Maps open ports to standard service labels (e.g., `22/SSH`, `80/HTTP`, `443/HTTPS`, `3306/MySQL`, `8000/HTTP-Alt`, `8080/HTTP-Proxy`) with `socket.getservbyport()` fallback.
- **Graceful Timeout Handling**: Configurable `--timeout` (default `0.5s`) prevents hang-ups on closed or filtered sockets and catches `socket.timeout` / `OSError` cleanly without uncaught exceptions.
- **Concurrent Inspection**: Uses `concurrent.futures.ThreadPoolExecutor` for fast, bounded-thread scanning.
- **Clean Tabular Summary & Log Export**: Prints a structured report of `PORT`, `PROTOCOL`, `STATE`, `SERVICE`, and `LATENCY`, with optional `--log-file` export.
- **Zero External Dependencies**: Built strictly using Python's standard library (`socket`, `sys`, `argparse`, `ipaddress`, `concurrent.futures`).

---

## Tech Stack

- **Language**: Python 3.10+
- **Standard Library Modules**: `socket`, `sys`, `argparse`, `ipaddress`, `concurrent.futures`, `dataclasses`, `unittest`

---

## Setup & Usage

```bash
git clone <your-repo-url>
cd authorized-local-port-inspector
python --version   # Requires Python 3.8+
```

### CLI Options

```bash
python port_inspector.py --help
```

| Flag | Description | Default |
|---|---|---|
| `-t`, `--target` | Target host (strictly `127.0.0.1` or `localhost`) | `127.0.0.1` |
| `-p`, `--ports` | Port(s) or range(s), e.g. `22,80,443,8000-8080` | `1-1024` |
| `--common` | Scan curated list of common service ports | `False` |
| `--timeout` | Socket connection timeout in seconds | `0.5` |
| `--workers` | Maximum concurrent worker threads | `50` |
| `--show-closed` | Include `CLOSED` and `TIMEOUT` ports in table | `False` |
| `--log-file` | Optional file path to save the tabular report | `None` |

### Examples

Scan common ports on localhost:
```bash
python port_inspector.py --common
```

Scan a custom range and save a log file:
```bash
python port_inspector.py --ports 3000,8000-8010,8080 --timeout 0.3 --log-file logs/execution_log.txt
```

Run the local test-service demo (starts temporary listeners on `127.0.0.1`, scans them, tests the safety guardrail, and saves `logs/execution_log.txt`):
```bash
python demo_local_services.py
```

---

## Sample Execution Output

Captured in [`logs/execution_log.txt`](logs/execution_log.txt):

```text
$ python port_inspector.py --target 127.0.0.1 --ports 3000,8000,8001,8002,8080 --timeout 0.3 --show-closed
======================================================================
  AUTHORIZED LOCAL PORT & SERVICE INSPECTOR (LOOPBACK-ONLY MODE)
======================================================================
  Timestamp       : 2026-12-07 14:28:32 UTC
  Target Host     : 127.0.0.1 (Verified Loopback Guardrail)
  Ports Inspected : 5
  Socket Timeout  : 0.30s
  Scan Duration   : 0.322s
  Summary         : 3 OPEN | 0 CLOSED | 2 TIMEOUT
----------------------------------------------------------------------
  PORT     PROTOCOL   STATE      SERVICE                  LATENCY
  ------   --------   --------   --------------------   ---------
  3000     TCP        OPEN       Dev-Web-Server            1.27ms
  8000     TCP        OPEN       HTTP-Alt                  0.99ms
  8001     TCP        TIMEOUT    -                       300.46ms
  8002     TCP        TIMEOUT    -                       315.72ms
  8080     TCP        OPEN       HTTP-Proxy               21.24ms
======================================================================
[Exit Code: 0]

$ python port_inspector.py --target 8.8.8.8 --ports 80,443
Error: SECURITY GUARDRAIL BLOCKED: Target IP '8.8.8.8' is not '127.0.0.1'. Scanning external or non-loopback addresses is strictly prohibited.
[Exit Code: 2]

$ python port_inspector.py --target example.com --ports 80
Error: SECURITY GUARDRAIL BLOCKED: External or unauthorized domain 'example.com' is prohibited. Only loopback target '127.0.0.1' (localhost) is allowed.
[Exit Code: 2]
```

---

## Socket Programming Fundamentals

1. **TCP Three-Way Handshake (`SOCK_STREAM`)**: Calling `socket.connect_ex(("127.0.0.1", port))` initiates a TCP `SYN` to the target port.
   - If a service is listening, the OS kernel completes the handshake (`SYN-ACK` / `ACK`) and `connect_ex` returns `0` (`OPEN`).
   - If no process is listening, the kernel responds with `RST` (or connection refused), returning a non-zero error code (`CLOSED`).
   - If no response arrives within the configured timeout window, the socket raises `socket.timeout` or returns a timeout error code (`TIMEOUT`), preventing thread starvation or infinite hang-ups.
2. **Resource Hygiene**: Every socket is opened inside a `with socket.socket(...) as sock:` context manager so file descriptors are deterministically closed immediately after probing.
3. **Bounded Concurrency**: Using `ThreadPoolExecutor` allows inspecting hundreds of ports without sequential blocking while bounding thread count (`--workers`) to avoid exhausting OS ephemeral sockets or file descriptors.

---

## Ethical Security Boundaries

- **Authorization Only**: Unauthorized port scanning of third-party networks, cloud infrastructure, or external hosts violates acceptable-use policies and may be illegal under computer misuse laws.
- **Hard-Coded Guardrail**: `validate_target()` runs *before* any DNS lookup or `socket.socket()` call and rejects any IP other than `127.0.0.1` and any hostname other than `localhost` (which itself is pinned to `127.0.0.1`).
- **Defensive Purpose**: This utility is strictly intended for developers and security interns to verify which local services are unintentionally bound on their own workstation during defensive auditing.

---

## Running the Test Suite

```bash
python -m unittest discover -s tests -v
```
