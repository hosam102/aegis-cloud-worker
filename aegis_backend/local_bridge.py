from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .cloud_worker_bundle import build_cloud_worker_zip
from .config import Settings, get_settings
from .database import JobDatabase
from .service import AegisEngineService, HttpServiceError
from .worker import ScanWorker


def make_handler_class(service: AegisEngineService):
    class AegisBridgeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, status: int, content_type: str, body: bytes, filename: str | None = None) -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 1_048_576:
                raise HttpServiceError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds 1MB limit.")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError as exc:
                raise HttpServiceError(400, "INVALID_JSON", f"Malformed JSON payload: {exc}") from exc

        def _require_auth(self) -> None:
            service.verify_api_key(self.headers.get("X-API-Key"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path in ("/health", "/api/v1/health"):
                    self._send_json(200, service.health())
                    return

                self._require_auth()

                if path == "/api/v1/capabilities":
                    self._send_json(200, service.capabilities())
                    return
                if path == "/api/v1/profiles":
                    self._send_json(200, service.list_profiles())
                    return
                if path == "/api/v1/jobs":
                    limit = int(qs.get("limit", ["30"])[0])
                    self._send_json(200, service.list_jobs(limit=limit))
                    return
                if path == "/api/v1/bundle/aegis-cloud-worker.zip":
                    zip_bytes = build_cloud_worker_zip()
                    self._send_bytes(200, "application/zip", zip_bytes, filename="aegis-cloud-worker.zip")
                    return

                m_report = re.fullmatch(r"/api/v1/jobs/([a-zA-Z0-9\-]+)/report", path)
                if m_report:
                    fmt = qs.get("format", ["json"])[0]
                    ctype, content, filename = service.export_report(m_report.group(1), fmt=fmt)
                    body_bytes = content.encode("utf-8") if isinstance(content, str) else content
                    self._send_bytes(200, ctype, body_bytes, filename=filename)
                    return

                m_job = re.fullmatch(r"/api/v1/jobs/([a-zA-Z0-9\-]+)", path)
                if m_job:
                    self._send_json(200, service.get_job(m_job.group(1)))
                    return

                self._send_json(404, {"error": "NOT_FOUND", "message": f"Route '{path}' not found."})
            except HttpServiceError as exc:
                self._send_json(exc.status_code, {"error": exc.code, "message": exc.message})
            except Exception as exc:
                self._send_json(500, {"error": "INTERNAL_ERROR", "message": str(exc)})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                self._require_auth()

                if path == "/api/v1/jobs":
                    body = self._read_json_body()
                    self._send_json(201, service.create_job(body))
                    return

                m_cancel = re.fullmatch(r"/api/v1/jobs/([a-zA-Z0-9\-]+)/cancel", path)
                if m_cancel:
                    self._send_json(200, service.cancel_job(m_cancel.group(1)))
                    return

                self._send_json(404, {"error": "NOT_FOUND", "message": f"Route '{path}' not found."})
            except HttpServiceError as exc:
                self._send_json(exc.status_code, {"error": exc.code, "message": exc.message})
            except Exception as exc:
                self._send_json(500, {"error": "INTERNAL_ERROR", "message": str(exc)})

    return AegisBridgeHandler


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_bridge_server(settings: Settings | None = None) -> tuple[ThreadingHTTPServer, AegisEngineService]:
    cfg = settings or get_settings()
    db = JobDatabase(cfg.db_path)
    worker = ScanWorker(db, cfg)
    worker.start()
    service = AegisEngineService(settings=cfg, db=db, worker=worker)
    server = ReusableThreadingHTTPServer((cfg.host, cfg.port), make_handler_class(service))
    return server, service
