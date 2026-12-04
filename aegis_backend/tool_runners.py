from __future__ import annotations

import html
import http.client
import json
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from .ssrf_guard import ValidatedTarget


COMMON_TCP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5601, 5900, 6379, 8000,
    8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
)

EXTERNAL_CLI_TOOLS: dict[str, list[str]] = {
    "nmap": ["nmap", "--version"],
    "nuclei": ["nuclei", "-version"],
    "nikto": ["nikto", "-Version"],
    "whatweb": ["whatweb", "--version"],
    "wafw00f": ["wafw00f", "--version"],
    "dig": ["dig", "-v"],
    "openssl": ["openssl", "version"],
    "sslscan": ["sslscan", "--version"],
    "httpx": ["httpx", "-version"],
    "katana": ["katana", "-version"],
    "ffuf": ["ffuf", "-V"],
    "sqlmap": ["sqlmap", "--version"],
    "dalfox": ["dalfox", "version"],
    "curl": ["curl", "--version"],
}

SECRET_PATTERNS = (
    (re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s\r\n]+"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|aws_secret_access_key|db_pass(?:word)?)\s*[:=]\s*['\"]?)([^\s'\"\r\n]{4,})"), r"\1[REDACTED_VALUE]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_CREDENTIAL]"),
    (re.compile(r"(?i)(set-cookie:\s*[^=;\r\n]+=)([^;\r\n]{8,})"), r"\1[REDACTED_COOKIE]"),
)

SQL_ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "sqlite3.operationalerror",
    "sqlite error",
    "near \"'\": syntax error",
    "unrecognized token",
    "pg::syntaxerror",
    "postgresql",
    "ora-00933",
    "ora-01756",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
)


def redact_secrets(text: str) -> str:
    masked = text or ""
    for pattern, repl in SECRET_PATTERNS:
        masked = pattern.sub(repl, masked)
    return masked


def cap_output(text: str, max_chars: int = 120_000) -> str:
    redacted = redact_secrets(text)
    if len(redacted) <= max_chars:
        return redacted
    return redacted[:max_chars] + f"\n... [truncated {len(redacted) - max_chars} chars]"


def run_subprocess_safe(
    cmd: list[str],
    *,
    timeout_sec: int,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    start = time.monotonic()
    cmd_str = " ".join(cmd)
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            shell=False,
        )
    except FileNotFoundError:
        return {
            "tool_available": False,
            "command": cmd_str,
            "exit_code": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "stdout": "",
            "stderr": "",
            "error_reason": f"TOOL_UNAVAILABLE: {cmd[0]} binary not found in PATH",
        }
    except Exception as exc:
        return {
            "tool_available": False,
            "command": cmd_str,
            "exit_code": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "stdout": "",
            "stderr": "",
            "error_reason": f"EXEC_FAILED: {exc}",
        }

    deadline = start + max(1, timeout_sec)
    while proc.poll() is None:
        if cancel_check and cancel_check():
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
            return {
                "tool_available": True,
                "command": cmd_str,
                "exit_code": -1,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "stdout": "",
                "stderr": "",
                "error_reason": "CANCELLED_BY_USER",
            }
        if time.monotonic() > deadline:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
            stdout_partial, stderr_partial = proc.communicate()
            return {
                "tool_available": True,
                "command": cmd_str,
                "exit_code": -1,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "stdout": cap_output(stdout_partial or ""),
                "stderr": cap_output(stderr_partial or ""),
                "error_reason": f"TIMEOUT_EXCEEDED ({timeout_sec}s)",
            }
        time.sleep(0.15)

    stdout_raw, stderr_raw = proc.communicate()
    return {
        "tool_available": True,
        "command": cmd_str,
        "exit_code": proc.returncode,
        "duration_ms": int((time.monotonic() - start) * 1000),
        "stdout": cap_output(stdout_raw or ""),
        "stderr": cap_output(stderr_raw or ""),
        "error_reason": None if proc.returncode == 0 else f"NON_ZERO_EXIT ({proc.returncode})",
    }


def detect_tool_capabilities() -> dict[str, Any]:
    tools: dict[str, dict[str, Any]] = {}
    for name, version_cmd in EXTERNAL_CLI_TOOLS.items():
        binary_path = shutil.which(name)
        if not binary_path:
            tools[name] = {
                "available": False,
                "path": None,
                "version": "",
                "status": "unavailable",
            }
            continue
        res = run_subprocess_safe(version_cmd, timeout_sec=3)
        version_line = (res["stdout"] or res["stderr"] or "").strip().splitlines()
        tools[name] = {
            "available": True,
            "path": binary_path,
            "version": version_line[0][:140] if version_line else "detected",
            "status": "available",
        }

    builtin_modules = {
        "python_dns_doh": {"available": True, "version": "Python 3 urllib + socket.getaddrinfo + DoH", "status": "available"},
        "python_tcp_probe": {"available": True, "version": "Python 3 non-blocking socket TCP connect", "status": "available"},
        "python_tls_inspector": {"available": True, "version": f"Python {ssl.OPENSSL_VERSION}", "status": "available"},
        "python_http_inspector": {"available": True, "version": "Python 3 http.client/urllib header & cookie analyzer", "status": "available"},
        "python_safe_verifier": {"available": True, "version": "Read-only Soft-404, Canary XSS & SQL error differential verifier", "status": "available"},
    }
    return {
        "external_tools": tools,
        "builtin_probes": builtin_modules,
    }


def _http_fetch(
    url: str,
    *,
    timeout_sec: int = 8,
    method: str = "GET",
    follow_redirects: bool = True,
) -> dict[str, Any]:
    start = time.monotonic()
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "User-Agent": "AEGIS-AI-SecurityAuditor/2.0 (Authorized Assessment)",
            "Accept": "text/html,application/json,text/plain,*/*;q=0.8",
        },
    )
    ctx = ssl.create_default_context()
    # In local lab or self-signed audit targets, we still capture the TLS failure in tls_audit
    # while allowing HTTP inspection to record real HTTP headers from the host under audit.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    handlers: list[Any] = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw_bytes = resp.read(256_000)
            body = raw_bytes.decode("utf-8", errors="replace")
            headers_list = list(resp.headers.items())
            return {
                "ok": True,
                "url": resp.geturl(),
                "status_code": resp.getcode(),
                "headers": headers_list,
                "body": body,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "error": None,
            }
    except urllib.error.HTTPError as http_err:
        raw_bytes = http_err.read(128_000) if http_err.fp else b""
        body = raw_bytes.decode("utf-8", errors="replace")
        headers_list = list(http_err.headers.items()) if http_err.headers else []
        return {
            "ok": True,
            "url": url,
            "status_code": http_err.code,
            "headers": headers_list,
            "body": body,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "error": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "url": url,
            "status_code": None,
            "headers": [],
            "body": "",
            "duration_ms": int((time.monotonic() - start) * 1000),
            "error": str(exc),
        }


def execute_dns_recon(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    timeout = limits["request_timeout_sec"]

    if target.is_ip_literal or target.is_local_or_private:
        runs.append(
            {
                "phase": 1,
                "tool_name": "python_dns_doh",
                "tool_available": True,
                "tool_version": capabilities["builtin_probes"]["python_dns_doh"]["version"],
                "command": f"socket.getaddrinfo('{target.host}') [local/IP target]",
                "exit_code": 0,
                "duration_ms": 1,
                "raw_stdout": f"Host: {target.host}\nResolved IPs (Local/Literal): {', '.join(target.resolved_ips) or 'None'}\nExternal DoH skipped cleanly for private/IP target.",
                "raw_stderr": "",
                "parsed_summary": {
                    "a_records": list(target.resolved_ips),
                    "aaaa_records": [],
                    "mx_records": [],
                    "ns_records": [],
                    "txt_records": [],
                    "spf": None,
                    "dmarc": None,
                    "is_local_or_ip": True,
                },
                "error_reason": None,
            }
        )
        return runs

    # Try external dig if installed
    if capabilities["external_tools"]["dig"]["available"]:
        dig_outputs: list[str] = []
        exit_codes: list[int] = []
        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            if cancel_check():
                break
            r = run_subprocess_safe(["dig", "+short", target.host, rtype], timeout_sec=timeout, cancel_check=cancel_check)
            exit_codes.append(r["exit_code"] if r["exit_code"] is not None else -1)
            dig_outputs.append(f";; {rtype}\n{r['stdout'].strip()}")
        runs.append(
            {
                "phase": 1,
                "tool_name": "dig",
                "tool_available": True,
                "tool_version": capabilities["external_tools"]["dig"]["version"],
                "command": f"dig +short {target.host} [A, AAAA, MX, NS, TXT]",
                "exit_code": 0 if all(c == 0 for c in exit_codes) else 1,
                "duration_ms": 50,
                "raw_stdout": "\n".join(dig_outputs),
                "raw_stderr": "",
                "parsed_summary": {"mode": "dig"},
                "error_reason": None,
            }
        )
    else:
        runs.append(
            {
                "phase": 1,
                "tool_name": "dig",
                "tool_available": False,
                "tool_version": "",
                "command": f"dig +short {target.host} A",
                "exit_code": None,
                "duration_ms": 0,
                "raw_stdout": "",
                "raw_stderr": "",
                "parsed_summary": {},
                "error_reason": "TOOL_UNAVAILABLE: dig binary not found in PATH; executed live DoH fallback instead.",
            }
        )

    # Live DNS-over-HTTPS (zero synthetic IPs!)
    start = time.monotonic()
    records: dict[str, list[str]] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "DMARC": []}
    errors: list[str] = []

    def query_doh(qname: str, qtype: str) -> list[str]:
        url = f"https://dns.google/resolve?name={urllib.parse.quote(qname)}&type={urllib.parse.quote(qtype)}"
        res = _http_fetch(url, timeout_sec=min(timeout, 6))
        if not res["ok"]:
            errors.append(f"DoH {qtype} ({qname}): {res['error']}")
            return []
        try:
            payload = json.loads(res["body"])
            answers = payload.get("Answer") or []
            return [str(a.get("data", "")).strip() for a in answers if a.get("data")]
        except json.JSONDecodeError as exc:
            errors.append(f"DoH parse error ({qtype}): {exc}")
            return []

    records["A"] = query_doh(target.host, "A")
    records["AAAA"] = query_doh(target.host, "AAAA")
    records["MX"] = query_doh(target.host, "MX")
    records["NS"] = query_doh(target.host, "NS")
    records["TXT"] = query_doh(target.host, "TXT")
    records["DMARC"] = query_doh(f"_dmarc.{target.host}", "TXT")

    if not records["A"] and target.resolved_ips:
        records["A"] = list(target.resolved_ips)

    spf_records = [t for t in records["TXT"] if "v=spf1" in t.lower()]
    dmarc_records = [t for t in records["DMARC"] if "v=dmarc1" in t.lower()]

    raw_lines = [
        f"Live DNS-over-HTTPS Query Target: {target.host}",
        f"A: {', '.join(records['A']) or 'None returned'}",
        f"AAAA: {', '.join(records['AAAA']) or 'None returned'}",
        f"MX: {', '.join(records['MX']) or 'None returned'}",
        f"NS: {', '.join(records['NS']) or 'None returned'}",
        f"TXT: {' | '.join(records['TXT']) or 'None returned'}",
        f"SPF: {' | '.join(spf_records) or 'Missing'}",
        f"DMARC (_dmarc): {' | '.join(dmarc_records) or 'Missing'}",
    ]
    if errors:
        raw_lines.append("Errors: " + "; ".join(errors))

    runs.append(
        {
            "phase": 1,
            "tool_name": "python_dns_doh",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_dns_doh"]["version"],
            "command": f"GET https://dns.google/resolve?name={target.host}&type=[A,AAAA,MX,NS,TXT]",
            "exit_code": 0 if not errors else 1,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "raw_stdout": "\n".join(raw_lines),
            "raw_stderr": "\n".join(errors),
            "parsed_summary": {
                "a_records": records["A"],
                "aaaa_records": records["AAAA"],
                "mx_records": records["MX"],
                "ns_records": records["NS"],
                "txt_records": records["TXT"],
                "spf": spf_records[0] if spf_records else None,
                "dmarc": dmarc_records[0] if dmarc_records else None,
                "errors": errors,
            },
            "error_reason": "; ".join(errors) if errors and not any(records.values()) else None,
        }
    )
    return runs


def execute_port_scan(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    max_ports = max(1, limits["max_ports"])
    timeout = limits["request_timeout_sec"]

    if capabilities["external_tools"]["nmap"]["available"]:
        cmd = [
            "nmap",
            "-sT",
            "-sV",
            "-Pn",
            "--top-ports",
            str(min(max_ports, 1000)),
            "-T3",
            "--open",
            target.host,
        ]
        if target.port:
            cmd = ["nmap", "-sT", "-sV", "-Pn", "-p", f"{target.port},80,443,22", target.host]
        res = run_subprocess_safe(cmd, timeout_sec=min(limits["max_duration_sec"], 120), cancel_check=cancel_check)
        open_ports: list[dict[str, Any]] = []
        for line in res["stdout"].splitlines():
            m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", line.strip())
            if m:
                open_ports.append({
                    "port": int(m.group(1)),
                    "proto": m.group(2),
                    "service": m.group(3),
                    "banner": m.group(4).strip(),
                })
        runs.append(
            {
                "phase": 2,
                "tool_name": "nmap",
                "tool_available": True,
                "tool_version": capabilities["external_tools"]["nmap"]["version"],
                "command": res["command"],
                "exit_code": res["exit_code"],
                "duration_ms": res["duration_ms"],
                "raw_stdout": res["stdout"],
                "raw_stderr": res["stderr"],
                "parsed_summary": {"open_ports": open_ports, "method": "nmap"},
                "error_reason": res["error_reason"],
            }
        )
        return runs

    # Explicit record of unavailable nmap
    runs.append(
        {
            "phase": 2,
            "tool_name": "nmap",
            "tool_available": False,
            "tool_version": "",
            "command": f"nmap -sT -sV -Pn --top-ports {max_ports} {target.host}",
            "exit_code": None,
            "duration_ms": 0,
            "raw_stdout": "",
            "raw_stderr": "",
            "parsed_summary": {},
            "error_reason": "TOOL_UNAVAILABLE: nmap binary not found in PATH; using python_tcp_probe instead.",
        }
    )

    # Real controlled TCP connect probe
    start = time.monotonic()
    port_list = list(COMMON_TCP_PORTS[:max_ports])
    if target.port and target.port not in port_list:
        port_list.insert(0, target.port)
    # If profile requested more ports than COMMON_TCP_PORTS, fill sequentially without absurd wait
    if len(port_list) < max_ports:
        extra = [p for p in range(1, min(65535, max_ports + 40)) if p not in port_list]
        port_list.extend(extra[: max_ports - len(port_list)])

    probe_ip = target.resolved_ips[0] if target.resolved_ips else target.host
    open_ports: list[dict[str, Any]] = []
    probe_timeout = min(2.0, float(timeout))

    def probe_one(p: int) -> dict[str, Any] | None:
        if cancel_check():
            return None
        s = socket.socket(socket.AF_INET6 if ":" in probe_ip else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(probe_timeout)
        try:
            err = s.connect_ex((probe_ip, p))
            if err != 0:
                return None
            banner = ""
            try:
                if p in (80, 8000, 8080, 8081, 3000, 5000, 8888, 9000):
                    s.sendall(f"HEAD / HTTP/1.0\r\nHost: {target.host}\r\n\r\n".encode("ascii", errors="ignore"))
                raw_b = s.recv(512)
                banner = raw_b.decode("utf-8", errors="replace").strip().replace("\r\n", " | ")[:180]
            except Exception:
                banner = ""
            return {"port": p, "proto": "tcp", "service": _guess_service_name(p), "banner": redact_secrets(banner)}
        except Exception:
            return None
        finally:
            try:
                s.close()
            except Exception:
                pass

    workers = max(1, min(limits["concurrency"] * 3, 20))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_one, p): p for p in port_list}
        for fut in as_completed(futures):
            if cancel_check():
                break
            res_item = fut.result()
            if res_item:
                open_ports.append(res_item)

    open_ports.sort(key=lambda x: x["port"])
    lines = [
        f"Python TCP Connect Probe against {target.host} ({probe_ip})",
        f"Ports Probed: {len(port_list)} | Open Ports Found: {len(open_ports)}",
    ]
    for item in open_ports:
        lines.append(f"OPEN {item['port']}/tcp ({item['service']}) banner={item['banner'] or '<silent>'}")

    runs.append(
        {
            "phase": 2,
            "tool_name": "python_tcp_probe",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_tcp_probe"]["version"],
            "command": f"python3 socket.connect_ex({probe_ip}, {len(port_list)} ports, timeout={probe_timeout}s)",
            "exit_code": 0,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "raw_stdout": "\n".join(lines),
            "raw_stderr": "",
            "parsed_summary": {"open_ports": open_ports, "ports_probed": len(port_list), "method": "python_tcp_probe"},
            "error_reason": None,
        }
    )
    return runs


def _guess_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "custom-http" if port in (3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000) else "unknown"


def execute_tls_audit(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    tls_port = target.port if (target.scheme == "https" and target.port) else 443
    timeout = limits["request_timeout_sec"]

    if capabilities["external_tools"]["sslscan"]["available"]:
        res = run_subprocess_safe(
            ["sslscan", "--no-colour", f"{target.host}:{tls_port}"],
            timeout_sec=min(timeout * 2, 30),
            cancel_check=cancel_check,
        )
        runs.append(
            {
                "phase": 3,
                "tool_name": "sslscan",
                "tool_available": True,
                "tool_version": capabilities["external_tools"]["sslscan"]["version"],
                "command": res["command"],
                "exit_code": res["exit_code"],
                "duration_ms": res["duration_ms"],
                "raw_stdout": res["stdout"],
                "raw_stderr": res["stderr"],
                "parsed_summary": {"port": tls_port},
                "error_reason": res["error_reason"],
            }
        )
    else:
        runs.append(
            {
                "phase": 3,
                "tool_name": "sslscan",
                "tool_available": False,
                "tool_version": "",
                "command": f"sslscan --no-colour {target.host}:{tls_port}",
                "exit_code": None,
                "duration_ms": 0,
                "raw_stdout": "",
                "raw_stderr": "",
                "parsed_summary": {},
                "error_reason": "TOOL_UNAVAILABLE: sslscan binary not found in PATH; using openssl & python_tls_inspector.",
            }
        )

    # Real OpenSSL s_client check if openssl exists
    if capabilities["external_tools"]["openssl"]["available"]:
        try:
            proc = subprocess.run(
                [
                    "openssl",
                    "s_client",
                    "-connect",
                    f"{target.host}:{tls_port}",
                    "-servername",
                    target.host,
                ],
                input="",
                capture_output=True,
                text=True,
                timeout=min(timeout, 10),
                shell=False,
            )
            openssl_out = cap_output(proc.stdout or "")
            openssl_err = cap_output(proc.stderr or "")
            openssl_code = proc.returncode
            err_reason = None if openssl_code == 0 else f"TLS handshake returned exit code {openssl_code}"
        except subprocess.TimeoutExpired:
            openssl_out, openssl_err, openssl_code = "", "Timeout connecting via openssl s_client", -1
            err_reason = "TIMEOUT_EXCEEDED (openssl s_client)"
        except Exception as exc:
            openssl_out, openssl_err, openssl_code = "", str(exc), -1
            err_reason = str(exc)

        runs.append(
            {
                "phase": 3,
                "tool_name": "openssl",
                "tool_available": True,
                "tool_version": capabilities["external_tools"]["openssl"]["version"],
                "command": f"openssl s_client -connect {target.host}:{tls_port} -servername {target.host}",
                "exit_code": openssl_code,
                "duration_ms": 200,
                "raw_stdout": openssl_out,
                "raw_stderr": openssl_err,
                "parsed_summary": {"port": tls_port, "handshake_ok": openssl_code == 0 and "BEGIN CERTIFICATE" in openssl_out},
                "error_reason": err_reason,
            }
        )

    # Python SSL socket inspection for structured cert validity & cipher parsing
    start = time.monotonic()
    cert_summary: dict[str, Any] = {"port": tls_port, "tls_enabled": False}
    raw_lines: list[str] = []
    err_reason = None
    exit_code = 0

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((target.host, tls_port), timeout=min(timeout, 8)) as sock:
            with ctx.wrap_socket(sock, server_hostname=target.host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                proto = ssock.version()
                cert_summary = {
                    "port": tls_port,
                    "tls_enabled": True,
                    "verified_chain": True,
                    "protocol": proto,
                    "cipher": cipher[0] if cipher else "",
                    "cipher_bits": cipher[2] if cipher else 0,
                    "subject": dict(x[0] for x in cert.get("subject", ())),
                    "issuer": dict(x[0] for x in cert.get("issuer", ())),
                    "notBefore": cert.get("notBefore"),
                    "notAfter": cert.get("notAfter"),
                    "san_count": len(cert.get("subjectAltName", ())),
                }
                raw_lines = [
                    f"TLS Connection Verified: {target.host}:{tls_port}",
                    f"Protocol: {proto} | Cipher: {cipher}",
                    f"Subject: {cert_summary['subject']}",
                    f"Issuer: {cert_summary['issuer']}",
                    f"Valid From: {cert.get('notBefore')} -> Until: {cert.get('notAfter')}",
                ]
    except ssl.SSLCertVerificationError as cert_err:
        exit_code = 2
        cert_summary = {
            "port": tls_port,
            "tls_enabled": True,
            "verified_chain": False,
            "verification_error": str(cert_err),
        }
        raw_lines = [f"TLS Certificate Verification Failure on {target.host}:{tls_port}: {cert_err}"]
        err_reason = str(cert_err)
    except Exception as exc:
        exit_code = 1
        cert_summary = {"port": tls_port, "tls_enabled": False, "error": str(exc)}
        raw_lines = [f"TLS Probe Unreachable/Not HTTPS on {target.host}:{tls_port}: {exc}"]
        err_reason = str(exc)

    runs.append(
        {
            "phase": 3,
            "tool_name": "python_tls_inspector",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_tls_inspector"]["version"],
            "command": f"ssl.create_default_context().wrap_socket({target.host}:{tls_port})",
            "exit_code": exit_code,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "raw_stdout": "\n".join(raw_lines),
            "raw_stderr": err_reason or "",
            "parsed_summary": cert_summary,
            "error_reason": err_reason,
        }
    )
    return runs


def execute_web_surface_audit(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    timeout = limits["request_timeout_sec"]

    for tool_name, cmd in (
        ("whatweb", ["whatweb", "--color=never", "-a", "1", target.base_url]),
        ("wafw00f", ["wafw00f", target.base_url]),
        ("httpx", ["httpx", "-silent", "-status-code", "-title", "-tech-detect", "-u", target.base_url]),
    ):
        if capabilities["external_tools"][tool_name]["available"]:
            res = run_subprocess_safe(cmd, timeout_sec=min(timeout * 2, 30), cancel_check=cancel_check)
            runs.append(
                {
                    "phase": 3,
                    "tool_name": tool_name,
                    "tool_available": True,
                    "tool_version": capabilities["external_tools"][tool_name]["version"],
                    "command": res["command"],
                    "exit_code": res["exit_code"],
                    "duration_ms": res["duration_ms"],
                    "raw_stdout": res["stdout"],
                    "raw_stderr": res["stderr"],
                    "parsed_summary": {"executed": True},
                    "error_reason": res["error_reason"],
                }
            )
        else:
            runs.append(
                {
                    "phase": 3,
                    "tool_name": tool_name,
                    "tool_available": False,
                    "tool_version": "",
                    "command": " ".join(cmd),
                    "exit_code": None,
                    "duration_ms": 0,
                    "raw_stdout": "",
                    "raw_stderr": "",
                    "parsed_summary": {},
                    "error_reason": f"TOOL_UNAVAILABLE: {tool_name} binary not found in PATH",
                }
            )

    # Real HTTP header, cookie, form & link inspection
    resp = _http_fetch(target.base_url, timeout_sec=timeout, method="GET")
    context: dict[str, Any] = {
        "reachable": resp["ok"],
        "status_code": resp["status_code"],
        "final_url": resp["url"],
        "headers": {},
        "missing_security_headers": [],
        "insecure_cookies": [],
        "server_banner": "",
        "powered_by": "",
        "cors_wildcard": False,
        "waf_hint": None,
        "discovered_links": [],
        "discovered_forms": [],
    }

    if not resp["ok"]:
        runs.append(
            {
                "phase": 3,
                "tool_name": "python_http_inspector",
                "tool_available": True,
                "tool_version": capabilities["builtin_probes"]["python_http_inspector"]["version"],
                "command": f"GET {target.base_url}",
                "exit_code": 1,
                "duration_ms": resp["duration_ms"],
                "raw_stdout": "",
                "raw_stderr": str(resp["error"]),
                "parsed_summary": context,
                "error_reason": f"HTTP request failed: {resp['error']}",
            }
        )
        return runs, context

    hdr_map: dict[str, str] = {}
    set_cookies: list[str] = []
    for k, v in resp["headers"]:
        kl = k.lower()
        if kl == "set-cookie":
            set_cookies.append(v)
        else:
            hdr_map[kl] = v

    expected_sec_headers = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ]
    missing = [h for h in expected_sec_headers if h not in hdr_map]

    insecure_cookies: list[str] = []
    for cookie in set_cookies:
        cl = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        flags_missing: list[str] = []
        if "httponly" not in cl:
            flags_missing.append("HttpOnly")
        if target.scheme == "https" and "secure" not in cl:
            flags_missing.append("Secure")
        if "samesite" not in cl:
            flags_missing.append("SameSite")
        if flags_missing:
            insecure_cookies.append(f"{cookie_name} (missing: {', '.join(flags_missing)})")

    waf_hint = None
    if "cf-ray" in hdr_map or "cloudflare" in hdr_map.get("server", "").lower():
        waf_hint = "Cloudflare"
    elif "x-sucuri-id" in hdr_map:
        waf_hint = "Sucuri WAF"
    elif "x-amzn-waf" in hdr_map or "awselb" in hdr_map.get("server", "").lower():
        waf_hint = "AWS WAF / ELB"
    elif "x-akamai-transformed" in hdr_map:
        waf_hint = "Akamai"

    body = resp["body"] or ""
    links = sorted(set(re.findall(r"""(?:href|src|action)=["']([^"'#]+)["']""", body, flags=re.IGNORECASE)))[:40]
    forms = _extract_forms(body, resp["url"])

    context.update(
        {
            "headers": hdr_map,
            "missing_security_headers": missing,
            "insecure_cookies": insecure_cookies,
            "server_banner": hdr_map.get("server", ""),
            "powered_by": hdr_map.get("x-powered-by", ""),
            "cors_wildcard": hdr_map.get("access-control-allow-origin", "").strip() == "*",
            "waf_hint": waf_hint,
            "discovered_links": links,
            "discovered_forms": forms,
        }
    )

    raw_hdr_lines = [f"{k}: {redact_secrets(v)}" for k, v in resp["headers"]]
    raw_out = (
        f"GET {target.base_url} -> HTTP {resp['status_code']} ({resp['url']})\n"
        f"Response Headers:\n" + "\n".join(raw_hdr_lines) + "\n\n"
        f"Missing Security Headers: {', '.join(missing) or 'None'}\n"
        f"Insecure Cookies: {', '.join(insecure_cookies) or 'None'}\n"
        f"Discovered Forms: {len(forms)} | Extracted Links: {len(links)}"
    )

    runs.append(
        {
            "phase": 3,
            "tool_name": "python_http_inspector",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_http_inspector"]["version"],
            "command": f"GET {target.base_url}",
            "exit_code": 0,
            "duration_ms": resp["duration_ms"],
            "raw_stdout": cap_output(raw_out),
            "raw_stderr": "",
            "parsed_summary": context,
            "error_reason": None,
        }
    )
    return runs, context


def _extract_forms(html_body: str, base_url: str) -> list[dict[str, Any]]:
    forms: list[dict[str, Any]] = []
    for m in re.finditer(r"<form\b([^>]*)>(.*?)</form>", html_body, flags=re.IGNORECASE | re.DOTALL):
        attrs, inner = m.group(1), m.group(2)
        action_m = re.search(r"""action=["']([^"']*)["']""", attrs, flags=re.IGNORECASE)
        method_m = re.search(r"""method=["']([^"']*)["']""", attrs, flags=re.IGNORECASE)
        action = urllib.parse.urljoin(base_url, action_m.group(1) if action_m else "")
        method = (method_m.group(1) if method_m else "GET").upper()
        inputs = re.findall(r"""<input\b[^>]*name=["']([^"']+)["']""", inner, flags=re.IGNORECASE)
        if inputs:
            forms.append({"action": action, "method": method, "inputs": inputs[:10]})
        if len(forms) >= 8:
            break
    return forms


def execute_path_audit(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    web_ctx: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    timeout = limits["request_timeout_sec"]

    for tool_name, cmd in (
        ("nikto", ["nikto", "-h", target.base_url, "-maxtime", f"{min(limits['max_duration_sec'], 45)}s"]),
        ("katana", ["katana", "-u", target.base_url, "-d", str(max(1, limits["crawl_depth"])), "-silent"]),
        ("ffuf", ["ffuf", "-u", f"{target.base_url}/FUZZ", "-s"]),
    ):
        if tool_name != "ffuf" and capabilities["external_tools"][tool_name]["available"]:
            res = run_subprocess_safe(cmd, timeout_sec=min(limits["max_duration_sec"], 120), cancel_check=cancel_check)
            runs.append(
                {
                    "phase": 3,
                    "tool_name": tool_name,
                    "tool_available": True,
                    "tool_version": capabilities["external_tools"][tool_name]["version"],
                    "command": res["command"],
                    "exit_code": res["exit_code"],
                    "duration_ms": res["duration_ms"],
                    "raw_stdout": res["stdout"],
                    "raw_stderr": res["stderr"],
                    "parsed_summary": {"executed": True},
                    "error_reason": res["error_reason"],
                }
            )
        else:
            runs.append(
                {
                    "phase": 3,
                    "tool_name": tool_name,
                    "tool_available": False if not capabilities["external_tools"][tool_name]["available"] else True,
                    "tool_version": capabilities["external_tools"][tool_name]["version"],
                    "command": " ".join(cmd),
                    "exit_code": None,
                    "duration_ms": 0,
                    "raw_stdout": "",
                    "raw_stderr": "",
                    "parsed_summary": {},
                    "error_reason": (
                        f"TOOL_UNAVAILABLE: {tool_name} binary not found in PATH"
                        if not capabilities["external_tools"][tool_name]["available"]
                        else "SKIPPED: no external wordlist configured for ffuf; using built-in targeted probe"
                    ),
                }
            )

    if not web_ctx.get("reachable"):
        return runs

    # Calibrated Soft-404 check + targeted sensitive leftover & metadata files
    start = time.monotonic()
    canary_path = f"/.aegis_soft404_check_{secrets.token_hex(4)}"
    canary_resp = _http_fetch(f"{target.base_url}{canary_path}", timeout_sec=timeout, follow_redirects=False)
    soft404_status = canary_resp["status_code"]
    soft404_len = len(canary_resp["body"] or "")
    is_catchall_200 = soft404_status == 200

    candidate_paths = [
        "/robots.txt",
        "/.well-known/security.txt",
        "/security.txt",
        "/sitemap.xml",
        "/.env",
        "/.git/HEAD",
        "/.git/config",
        "/openapi.json",
        "/swagger.json",
        "/admin",
        "/login",
        "/backup.zip",
    ]
    if limits["crawl_depth"] >= 2:
        candidate_paths.extend(["/api", "/api/health", "/config.json", "/.DS_Store"])

    path_results: list[dict[str, Any]] = []
    verified_exposures: list[dict[str, Any]] = []
    soft404_rejected: list[dict[str, Any]] = []

    for path_item in candidate_paths:
        if cancel_check():
            break
        r = _http_fetch(f"{target.base_url}{path_item}", timeout_sec=timeout, follow_redirects=False)
        code = r["status_code"]
        body = r["body"] or ""
        ctype = ""
        for hk, hv in r["headers"]:
            if hk.lower() == "content-type":
                ctype = hv.lower()
                break

        looks_like_soft404 = (
            is_catchall_200
            and code == 200
            and ("text/html" in ctype or abs(len(body) - soft404_len) < 80)
        )

        entry = {
            "path": path_item,
            "status_code": code,
            "content_type": ctype,
            "body_length": len(body),
            "soft_404_masked": looks_like_soft404,
            "verified_exposure": False,
            "evidence": "",
        }

        if code == 200 and not looks_like_soft404:
            if path_item == "/.env" and re.search(r"^[A-Z0-9_]{2,}\s*=", body, flags=re.MULTILINE):
                entry["verified_exposure"] = True
                entry["evidence"] = redact_secrets(body[:300])
                verified_exposures.append(entry)
            elif path_item == "/.git/HEAD" and "ref: refs/" in body:
                entry["verified_exposure"] = True
                entry["evidence"] = body[:200]
                verified_exposures.append(entry)
            elif path_item == "/.git/config" and "[core]" in body:
                entry["verified_exposure"] = True
                entry["evidence"] = redact_secrets(body[:250])
                verified_exposures.append(entry)
            elif path_item in ("/openapi.json", "/swagger.json") and ("openapi" in body.lower() or "swagger" in body.lower()):
                entry["verified_exposure"] = True
                entry["evidence"] = body[:250]
                verified_exposures.append(entry)
        elif looks_like_soft404 and path_item in ("/.env", "/.git/HEAD", "/.git/config"):
            soft404_rejected.append(entry)

        path_results.append(entry)

    raw_lines = [
        f"Soft-404 Canary ({canary_path}): HTTP {soft404_status} (len={soft404_len}, catchall_200={is_catchall_200})",
        f"Checked {len(path_results)} paths | Verified Sensitive Exposures: {len(verified_exposures)} | Soft-404 Masked: {len(soft404_rejected)}",
    ]
    for p in path_results:
        raw_lines.append(
            f"  {p['path']} -> HTTP {p['status_code']} ({p['content_type'] or 'unknown'}, {p['body_length']}B) "
            f"[verified_exposure={p['verified_exposure']}, soft404={p['soft_404_masked']}]"
        )

    runs.append(
        {
            "phase": 3,
            "tool_name": "python_safe_verifier",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_safe_verifier"]["version"],
            "command": f"Soft-404 calibrated path & artifact audit ({target.base_url})",
            "exit_code": 0,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "raw_stdout": cap_output("\n".join(raw_lines)),
            "raw_stderr": "",
            "parsed_summary": {
                "soft404_catchall_200": is_catchall_200,
                "path_results": path_results,
                "verified_exposures": verified_exposures,
                "soft404_rejected": soft404_rejected,
            },
            "error_reason": None,
        }
    )
    return runs


def execute_safe_verification(
    target: ValidatedTarget,
    limits: dict[str, int],
    capabilities: dict[str, Any],
    web_ctx: dict[str, Any],
    cancel_check: Callable[[], bool],
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    timeout = limits["request_timeout_sec"]

    for tool_name, cmd in (
        ("nuclei", ["nuclei", "-u", target.base_url, "-severity", "low,medium,high,critical", "-silent", "-jsonl", "-duc", "-rl", "20", "-c", "2"]),
        ("dalfox", ["dalfox", "url", target.base_url, "--silence", "--skip-bav"]),
        ("sqlmap", ["sqlmap", "-u", target.base_url, "--batch", "--smart", "--level=1", "--risk=1", "--crawl=1"]),
    ):
        if capabilities["external_tools"][tool_name]["available"]:
            res = run_subprocess_safe(cmd, timeout_sec=min(limits["max_duration_sec"], 120), cancel_check=cancel_check)
            runs.append(
                {
                    "phase": 4,
                    "tool_name": tool_name,
                    "tool_available": True,
                    "tool_version": capabilities["external_tools"][tool_name]["version"],
                    "command": res["command"],
                    "exit_code": res["exit_code"],
                    "duration_ms": res["duration_ms"],
                    "raw_stdout": res["stdout"],
                    "raw_stderr": res["stderr"],
                    "parsed_summary": {"executed": True},
                    "error_reason": res["error_reason"],
                }
            )
        else:
            runs.append(
                {
                    "phase": 4,
                    "tool_name": tool_name,
                    "tool_available": False,
                    "tool_version": "",
                    "command": " ".join(cmd),
                    "exit_code": None,
                    "duration_ms": 0,
                    "raw_stdout": "",
                    "raw_stderr": "",
                    "parsed_summary": {},
                    "error_reason": f"TOOL_UNAVAILABLE: {tool_name} binary not found in PATH",
                }
            )

    if not web_ctx.get("reachable"):
        return runs

    # Built-in Non-Destructive Canary XSS & SQL Error Differential Verification
    start = time.monotonic()
    targets_to_test: list[tuple[str, str]] = []

    # 1. Links with query params from homepage
    for link in web_ctx.get("discovered_links", []):
        abs_url = urllib.parse.urljoin(target.base_url, link)
        parsed = urllib.parse.urlparse(abs_url)
        if parsed.netloc == urllib.parse.urlparse(target.base_url).netloc and parsed.query:
            q_keys = list(urllib.parse.parse_qs(parsed.query).keys())
            if q_keys:
                base_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                targets_to_test.append((base_ep, q_keys[0]))

    # 2. Discovered GET forms
    for form in web_ctx.get("discovered_forms", []):
        if form.get("method") == "GET" and form.get("inputs"):
            targets_to_test.append((form["action"], form["inputs"][0]))

    # Deduplicate and cap safely
    seen_pairs: set[tuple[str, str]] = set()
    unique_pairs: list[tuple[str, str]] = []
    for ep, param in targets_to_test:
        if (ep, param) not in seen_pairs:
            seen_pairs.add((ep, param))
            unique_pairs.append((ep, param))
        if len(unique_pairs) >= 6:
            break

    reflected_canary_findings: list[dict[str, Any]] = []
    sql_diff_findings: list[dict[str, Any]] = []
    raw_lines = [f"Safe Read-Only Verification Targets Discovered: {len(unique_pairs)}"]

    canary_token = "AEGISCANARY9472\"'<>"
    for ep, param in unique_pairs:
        if cancel_check():
            break

        clean_url = f"{ep}?{urllib.parse.urlencode({param: 'aegis_baseline'})}"
        baseline = _http_fetch(clean_url, timeout_sec=timeout)

        # Safe XSS Canary Probe (non-executable canary)
        xss_url = f"{ep}?{urllib.parse.urlencode({param: canary_token})}"
        xss_res = _http_fetch(xss_url, timeout_sec=timeout)
        xss_body = xss_res["body"] or ""
        xss_ctype = next((v.lower() for k, v in xss_res["headers"] if k.lower() == "content-type"), "")
        raw_reflected = canary_token in xss_body and ("html" in xss_ctype or "<html" in xss_body.lower() or "<body" in xss_body.lower())
        encoded_reflected = html.escape(canary_token) in xss_body

        raw_lines.append(
            f"[XSS Canary] {xss_url} -> HTTP {xss_res['status_code']} | unencoded_html_reflection={raw_reflected} | encoded={encoded_reflected}"
        )
        if raw_reflected:
            idx = xss_body.find(canary_token)
            snippet = xss_body[max(0, idx - 60) : idx + 90]
            reflected_canary_findings.append(
                {
                    "endpoint": ep,
                    "parameter": param,
                    "probe_url": xss_url,
                    "status_code": xss_res["status_code"],
                    "snippet": snippet,
                }
            )

        # Safe SQL Differential Error Probe (single quote syntax check only)
        sqli_qs = urllib.parse.urlencode({param: "'"})
        sqli_url = f"{ep}?{sqli_qs}"
        sqli_res = _http_fetch(sqli_url, timeout_sec=timeout)
        sqli_body_lower = (sqli_res["body"] or "").lower()
        base_body_lower = (baseline["body"] or "").lower()
        matched_sig = next(
            (sig for sig in SQL_ERROR_SIGNATURES if sig in sqli_body_lower and sig not in base_body_lower),
            None,
        )
        raw_lines.append(
            f"[SQL Differential] {sqli_url} -> HTTP {sqli_res['status_code']} (baseline={baseline['status_code']}) | error_sig={matched_sig or 'None'}"
        )
        if matched_sig:
            idx = sqli_body_lower.find(matched_sig)
            snippet = (sqli_res["body"] or "")[max(0, idx - 40) : idx + 120]
            sql_diff_findings.append(
                {
                    "endpoint": ep,
                    "parameter": param,
                    "probe_url": sqli_url,
                    "baseline_status": baseline["status_code"],
                    "probe_status": sqli_res["status_code"],
                    "matched_signature": matched_sig,
                    "snippet": snippet,
                }
            )

    runs.append(
        {
            "phase": 4,
            "tool_name": "python_safe_verifier",
            "tool_available": True,
            "tool_version": capabilities["builtin_probes"]["python_safe_verifier"]["version"],
            "command": f"Non-destructive Canary XSS & SQL Error Differential Verification ({len(unique_pairs)} parameters)",
            "exit_code": 0,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "raw_stdout": cap_output("\n".join(raw_lines)),
            "raw_stderr": "",
            "parsed_summary": {
                "tested_parameters": unique_pairs,
                "reflected_canary_findings": reflected_canary_findings,
                "sql_diff_findings": sql_diff_findings,
            },
            "error_reason": None,
        }
    )
    return runs
