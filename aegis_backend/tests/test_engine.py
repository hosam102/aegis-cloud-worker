from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from unittest.mock import patch

from fastapi.testclient import TestClient
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegis_backend.cloud_worker_bundle import build_cloud_worker_zip
from aegis_backend.config import Settings
from aegis_backend.database import JobDatabase
from aegis_backend.evidence_engine import evaluate_evidence
from aegis_backend.local_bridge import start_bridge_server
from aegis_backend.main import create_app
from aegis_backend.profiles import PROFILES, resolve_resource_limits
from aegis_backend.ssrf_guard import validate_target
from aegis_backend.tool_runners import redact_secrets, run_subprocess_safe


def _make_vuln_lab_handler():
    lab_db = sqlite3.connect(":memory:", check_same_thread=False)
    lab_lock = threading.Lock()
    lab_db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    lab_db.execute("INSERT INTO items (id, name) VALUES (1, 'Sample Lab Item')")
    lab_db.commit()

    class VulnLabHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/":
                body = (
                    "<html><body><h1>AEGIS Controlled Lab</h1>"
                    "<a href='/search?q=hello'>Search</a>"
                    "<a href='/item?id=1'>Item</a>"
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Server", "Apache/2.4.49 (LabTest)")
                self.send_header("Set-Cookie", "aegis_lab_sess=labsecret998877; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/.env":
                body = b"APP_ENV=lab\nDB_PASSWORD=SuperSecretLabPassword999\nAPI_KEY=AIzaLabSecret12345678901234567890\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/.git/HEAD":
                body = b"ref: refs/heads/main\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/search":
                q = qs.get("q", [""])[0]
                body = f"<html><body>Results for: {q}</body></html>".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/item":
                raw_id = qs.get("id", ["1"])[0]
                try:
                    with lab_lock:
                        rows = lab_db.execute(f"SELECT id, name FROM items WHERE id = {raw_id}").fetchall()
                    body = json.dumps({"items": rows}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                except sqlite3.Error as exc:
                    body = f"sqlite3.OperationalError: {exc}".encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.send_header("Content-Length", "9")
            self.end_headers()
            self.wfile.write(b"Not Found")

    return VulnLabHandler


class Soft404CatchAllHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = b"<!doctype html><html><body><div id='spa-root'>SPA Shell</div></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class AegisBackendTests(unittest.TestCase):
    def test_01_profiles_and_resource_clamping(self):
        self.assertEqual(len(PROFILES), 9)
        settings = Settings(
            api_key="test-key",
            allow_local_lab=False,
            db_path=Path("/tmp/nonexistent.db"),
            host="127.0.0.1",
            port=8000,
            max_concurrent_jobs=2,
            hard_max_duration_sec=300,
            hard_max_ports=200,
            hard_max_depth=3,
            hard_max_concurrency=5,
            gemini_model="gemini-2.5-flash",
        )
        profile, limits = resolve_resource_limits(
            "standard_audit",
            {"max_ports": 999999, "max_duration_sec": 999999, "concurrency": 50, "crawl_depth": 10},
            settings,
        )
        self.assertEqual(profile.id, "standard_audit")
        self.assertEqual(limits["max_ports"], 200)
        self.assertEqual(limits["max_duration_sec"], 300)
        self.assertEqual(limits["concurrency"], 5)
        self.assertEqual(limits["crawl_depth"], 3)

    def test_02_ssrf_guard_and_allow_local_lab(self):
        # Always blocks cloud metadata regardless of ALLOW_LOCAL_LAB
        with self.assertRaises(ValueError):
            validate_target("http://169.254.169.254/latest/meta-data", allow_local_lab=True)
        with self.assertRaises(ValueError):
            validate_target("http://metadata.google.internal", allow_local_lab=True)

        # Blocks loopback/private when allow_local_lab=False
        with self.assertRaises(ValueError):
            validate_target("http://127.0.0.1:8080", allow_local_lab=False)
        with self.assertRaises(ValueError):
            validate_target("http://localhost:3000", allow_local_lab=False)
        with self.assertRaises(ValueError):
            validate_target("http://192.168.1.10", allow_local_lab=False)

        # Blocks shell metacharacters & unsupported schemes
        with self.assertRaises(ValueError):
            validate_target("https://example.com;id", allow_local_lab=False)
        with self.assertRaises(ValueError):
            validate_target("file:///etc/passwd", allow_local_lab=True)

        # Permits localhost lab when ALLOW_LOCAL_LAB=true
        t = validate_target("http://127.0.0.1:8080", allow_local_lab=True)
        self.assertTrue(t.local_lab_permitted)
        self.assertEqual(t.base_url, "http://127.0.0.1:8080")

    def test_03_secret_redaction_and_subprocess_runner(self):
        sample = "Authorization: Bearer supersecret999\nDB_PASSWORD=MyDbPass456\nAPI_KEY=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12"
        masked = redact_secrets(sample)
        self.assertNotIn("supersecret999", masked)
        self.assertNotIn("MyDbPass456", masked)
        self.assertNotIn("AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12", masked)

        # Missing binary must report TOOL_UNAVAILABLE cleanly
        missing = run_subprocess_safe(["definitely_missing_aegis_binary_xyz"], timeout_sec=2)
        self.assertFalse(missing["tool_available"])
        self.assertIn("TOOL_UNAVAILABLE", missing["error_reason"])

        # Timeout enforcement must stop sleeping process
        timed_out = run_subprocess_safe(["python3", "-c", "import time; time.sleep(5)"], timeout_sec=1)
        self.assertTrue(timed_out["tool_available"])
        self.assertIn("TIMEOUT_EXCEEDED", timed_out["error_reason"])

    def test_04_health_is_public_scan_api_requires_key_and_cors_is_open(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            settings = Settings(
                api_key="cors-test-key",
                allow_local_lab=False,
                db_path=Path(tmpdir) / "api.db",
                host="127.0.0.1",
                port=8000,
                max_concurrent_jobs=1,
                hard_max_duration_sec=120,
                hard_max_ports=50,
                hard_max_depth=2,
                hard_max_concurrency=2,
                gemini_model="gemini-2.5-flash",
            )
            with patch("aegis_backend.main.get_settings", return_value=settings):
                app = create_app()
            with TestClient(app) as client:
                self.assertEqual(client.get("/health").status_code, 200)
                self.assertEqual(client.get("/api/v1/profiles").status_code, 401)
                preflight = client.options(
                    "/api/v1/jobs",
                    headers={
                        "Origin": "https://aistudio.google.com",
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "content-type,x-api-key",
                    },
                )
                self.assertEqual(preflight.status_code, 200)
                self.assertEqual(preflight.headers.get("access-control-allow-origin"), "*")
                self.assertIn("POST", preflight.headers.get("access-control-allow-methods", ""))
                self.assertIn("x-api-key", preflight.headers.get("access-control-allow-headers", "").lower())

    def test_05_timed_out_tool_is_inconclusive(self):
        target = validate_target("http://127.0.0.1:8080", allow_local_lab=True)
        runs = [{
            "id": 1,
            "phase": 4,
            "tool_name": "nuclei",
            "tool_available": True,
            "error_reason": "TIMEOUT_EXCEEDED (60s)",
            "raw_stdout": "",
            "raw_stderr": "",
            "parsed_summary": {},
        }]
        findings, _ = evaluate_evidence(target, runs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["classification"], "INCONCLUSIVE")

    def test_07_banner_only_stays_potential_never_verified(self):
        target = validate_target("http://127.0.0.1:8080", allow_local_lab=True)
        tool_runs = [
            {
                "id": 1,
                "phase": 3,
                "tool_name": "python_http_inspector",
                "tool_available": True,
                "error_reason": None,
                "raw_stdout": "Server: Apache/2.4.49 (Unix)",
                "raw_stderr": "",
                "parsed_summary": {
                    "reachable": True,
                    "status_code": 200,
                    "final_url": "http://127.0.0.1:8080",
                    "missing_security_headers": [],
                    "insecure_cookies": [],
                    "server_banner": "Apache/2.4.49 (Unix)",
                    "powered_by": "",
                    "cors_wildcard": False,
                },
            }
        ]
        findings, _ = evaluate_evidence(target, tool_runs)
        banner_findings = [f for f in findings if f["category"] == "Software Version Triage"]
        self.assertEqual(len(banner_findings), 1)
        self.assertEqual(banner_findings[0]["classification"], "POTENTIAL")

    def test_06_sqlite_recovery_and_api_auth_plus_live_lab_scan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test_aegis.db"

            # Pre-seed an interrupted Running job to verify startup recovery
            seed_db = JobDatabase(db_path)
            interrupted_id = seed_db.create_job(
                target_input="http://127.0.0.1:9999",
                normalized_host="127.0.0.1",
                base_url="http://127.0.0.1:9999",
                profile_id="quick_surface",
                resource_limits={"max_ports": 5, "request_timeout_sec": 2, "max_duration_sec": 30, "concurrency": 1, "crawl_depth": 1},
                authorization_confirmed=True,
                allow_local_lab=True,
                steps=[(1, "dns_recon", "python_dns_doh")],
            )
            seed_db.claim_next_queued_job()
            seed_db.close()

            # Start real local vulnerable HTTP lab
            vuln_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_vuln_lab_handler())
            vuln_port = vuln_server.server_address[1]
            vuln_thread = threading.Thread(target=vuln_server.serve_forever, daemon=True)
            vuln_thread.start()

            # Start real catch-all SPA server for soft-404 test
            spa_server = ThreadingHTTPServer(("127.0.0.1", 0), Soft404CatchAllHandler)
            spa_port = spa_server.server_address[1]
            spa_thread = threading.Thread(target=spa_server.serve_forever, daemon=True)
            spa_thread.start()

            # Start real Python bridge API + worker on ephemeral port
            settings = Settings(
                api_key="secret-aegis-test-key",
                allow_local_lab=True,
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                max_concurrent_jobs=1,
                hard_max_duration_sec=120,
                hard_max_ports=50,
                hard_max_depth=2,
                hard_max_concurrency=4,
                gemini_model="gemini-2.5-flash",
            )
            api_server, service = start_bridge_server(settings)
            api_port = api_server.server_address[1]
            api_thread = threading.Thread(target=api_server.serve_forever, daemon=True)
            api_thread.start()

            try:
                base_api = f"http://127.0.0.1:{api_port}"

                # 1. Startup recovery check
                recovered = service.get_job(interrupted_id)["job"]
                self.assertEqual(recovered["status"], "Failed")
                self.assertIn("interrupted", recovered["error_message"].lower())

                # 2. X-API-Key rejection check (no key & wrong key)
                with self.assertRaises(urllib.error.HTTPError) as ctx_no_key:
                    urllib.request.urlopen(f"{base_api}/api/v1/profiles", timeout=5)
                self.assertEqual(ctx_no_key.exception.code, 401)

                bad_req = urllib.request.Request(
                    f"{base_api}/api/v1/profiles",
                    headers={"X-API-Key": "wrong-key"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_bad_key:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx_bad_key.exception.code, 401)

                # 3. Valid X-API-Key fetches 9 profiles & capabilities
                def api_req(path: str, method: str = "GET", body: dict | None = None):
                    data = json.dumps(body).encode("utf-8") if body is not None else None
                    hdrs = {"X-API-Key": "secret-aegis-test-key"}
                    if data is not None:
                        hdrs["Content-Type"] = "application/json"
                    req = urllib.request.Request(f"{base_api}{path}", data=data, headers=hdrs, method=method)
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return resp.status, resp.read()

                st, prof_raw = api_req("/api/v1/profiles")
                self.assertEqual(st, 200)
                self.assertEqual(len(json.loads(prof_raw)["profiles"]), 9)

                # 4. Require legal authorization confirmation
                with self.assertRaises(urllib.error.HTTPError) as ctx_auth:
                    api_req(
                        "/api/v1/jobs",
                        method="POST",
                        body={"target": f"http://127.0.0.1:{vuln_port}", "profile_id": "standard_audit", "authorization_confirmed": False},
                    )
                self.assertEqual(ctx_auth.exception.code, 400)

                # 5. Launch real scan against controlled local vulnerable lab
                st_create, create_raw = api_req(
                    "/api/v1/jobs",
                    method="POST",
                    body={
                        "target": f"http://127.0.0.1:{vuln_port}",
                        "profile_id": "standard_audit",
                        "authorization_confirmed": True,
                        "resource_limits": {"max_ports": 5, "request_timeout_sec": 3, "max_duration_sec": 60, "concurrency": 2, "crawl_depth": 2},
                    },
                )
                self.assertEqual(st_create, 201)
                job_id = json.loads(create_raw)["job"]["id"]

                # Poll until completed
                final_job = None
                for _ in range(80):
                    _, j_raw = api_req(f"/api/v1/jobs/{job_id}")
                    final_job = json.loads(j_raw)["job"]
                    if final_job["status"] in ("Completed", "Failed", "Cancelled"):
                        break
                    time.sleep(0.25)

                self.assertIsNotNone(final_job)
                self.assertEqual(final_job["status"], "Completed")
                self.assertEqual(final_job["progress_pct"], 100)

                findings = final_job["findings"]
                classifications = {f["category"]: f["classification"] for f in findings}
                titles_en = [f["title_en"] for f in findings]

                # Verify real evidence findings & anti-exaggeration rules
                self.assertEqual(classifications.get("Security Misconfiguration"), "VERIFIED")
                self.assertEqual(classifications.get("Session Management"), "VERIFIED")
                self.assertEqual(classifications.get("Sensitive Data Exposure"), "VERIFIED")
                self.assertEqual(classifications.get("Cross-Site Scripting (XSS)"), "VERIFIED")
                self.assertEqual(classifications.get("SQL Injection Exposure"), "VERIFIED")
                self.assertEqual(classifications.get("Software Version Triage"), "POTENTIAL")  # Apache/2.4.49 stays POTENTIAL!
                self.assertTrue(any(".env" in t for t in titles_en))

                # Secrets in raw tool runs must be redacted
                env_runs = [tr for tr in final_job["tool_runs"] if "env" in tr["raw_stdout"].lower() and tr["phase"] == 3]
                self.assertTrue(env_runs)
                for tr in env_runs:
                    self.assertNotIn("SuperSecretLabPassword999", tr["raw_stdout"])
                    self.assertNotIn("AIzaLabSecret12345678901234567890", tr["raw_stdout"])

                # 6. Verify Soft-404 catch-all does NOT report false VERIFIED .env leak
                _, spa_raw = api_req(
                    "/api/v1/jobs",
                    method="POST",
                    body={
                        "target": f"http://127.0.0.1:{spa_port}",
                        "profile_id": "web_owasp_top10",
                        "authorization_confirmed": True,
                        "resource_limits": {"max_ports": 5, "request_timeout_sec": 3, "max_duration_sec": 45, "concurrency": 2, "crawl_depth": 1},
                    },
                )
                spa_job_id = json.loads(spa_raw)["job"]["id"]
                spa_job = None
                for _ in range(60):
                    _, sj_raw = api_req(f"/api/v1/jobs/{spa_job_id}")
                    spa_job = json.loads(sj_raw)["job"]
                    if spa_job["status"] in ("Completed", "Failed", "Cancelled"):
                        break
                    time.sleep(0.2)
                self.assertEqual(spa_job["status"], "Completed")
                spa_verified_leaks = [f for f in spa_job["findings"] if f["category"] == "Sensitive Data Exposure"]
                spa_fps = [f for f in spa_job["findings"] if f["classification"] == "FALSE POSITIVE"]
                self.assertEqual(len(spa_verified_leaks), 0)
                self.assertGreaterEqual(len(spa_fps), 1)

                # 7. Verify report exports (JSON, CSV, HTML) & Verbatim Raw Logs + Sign-off
                _, rep_json_raw = api_req(f"/api/v1/jobs/{job_id}/report?format=json")
                rep_json = json.loads(rep_json_raw)
                self.assertIn("verbatim_raw_logs", rep_json)
                self.assertGreater(len(rep_json["verbatim_raw_logs"]), 0)
                self.assertIn("Eng. Hosam Marzah", rep_json["report_metadata"]["sign_off"])

                _, rep_csv = api_req(f"/api/v1/jobs/{job_id}/report?format=csv")
                self.assertIn("Finding Code,Phase,Classification", rep_csv.decode("utf-8"))

                _, rep_html = api_req(f"/api/v1/jobs/{job_id}/report?format=html")
                html_txt = rep_html.decode("utf-8")
                self.assertIn("Verbatim Raw Logs", html_txt)
                self.assertIn("المهندس حسام مرزح", html_txt)

                # 8. Verify cancellation workflow
                _, cancel_create = api_req(
                    "/api/v1/jobs",
                    method="POST",
                    body={
                        "target": f"http://127.0.0.1:{vuln_port}",
                        "profile_id": "deep_infra_web",
                        "authorization_confirmed": True,
                        "resource_limits": {"max_ports": 50, "request_timeout_sec": 3, "max_duration_sec": 90, "concurrency": 2, "crawl_depth": 2},
                    },
                )
                cancel_job_id = json.loads(cancel_create)["job"]["id"]
                st_c, _ = api_req(f"/api/v1/jobs/{cancel_job_id}/cancel", method="POST", body={})
                self.assertEqual(st_c, 200)
                cancelled_job = None
                for _ in range(40):
                    _, cj_raw = api_req(f"/api/v1/jobs/{cancel_job_id}")
                    cancelled_job = json.loads(cj_raw)["job"]
                    if cancelled_job["status"] in ("Cancelled", "Completed", "Failed"):
                        break
                    time.sleep(0.15)
                self.assertEqual(cancelled_job["status"], "Cancelled")

                # 9. Verify cloud bundle ZIP contents
                _, zip_bytes = api_req("/api/v1/bundle/aegis-cloud-worker.zip")
                with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                    names = set(zf.namelist())
                    for expected in (
                        "Dockerfile",
                        "requirements.txt",
                        "render.yaml",
                        ".env.example",
                        ".gitignore",
                        "README.md",
                        "aegis_backend/main.py",
                        "aegis_backend/worker.py",
                        "aegis_backend/tests/test_engine.py",
                    ):
                        self.assertIn(expected, names)
            finally:
                api_server.shutdown()
                service.worker.stop()
                service.db.close()
                api_server.server_close()
                vuln_server.shutdown()
                vuln_server.server_close()
                spa_server.shutdown()
                spa_server.server_close()


if __name__ == "__main__":
    unittest.main()
