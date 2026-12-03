from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Any

from .config import Settings
from .database import JobDatabase
from .profiles import list_profiles_payload, resolve_resource_limits
from .reports import build_csv_report, build_html_report, build_json_report
from .ssrf_guard import validate_target
from .tool_runners import detect_tool_capabilities
from .worker import ScanWorker


class HttpServiceError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


STEP_TOOL_MAP = {
    "dns_recon": "dig / python_dns_doh",
    "port_scan": "nmap / python_tcp_probe",
    "tls_audit": "sslscan / openssl / python_tls_inspector",
    "web_surface": "whatweb / wafw00f / httpx / python_http_inspector",
    "path_audit": "nikto / katana / ffuf / python_safe_verifier",
    "safe_poc": "nuclei / dalfox / sqlmap / python_safe_verifier",
}

STEP_PHASE_MAP = {
    "dns_recon": 1,
    "port_scan": 2,
    "tls_audit": 3,
    "web_surface": 3,
    "path_audit": 3,
    "safe_poc": 4,
}


@dataclass
class AegisEngineService:
    settings: Settings
    db: JobDatabase
    worker: ScanWorker

    def verify_api_key(self, provided_key: str | None) -> None:
        expected = self.settings.api_key
        if not expected:
            raise HttpServiceError(
                503,
                "SERVER_API_KEY_NOT_CONFIGURED",
                "AEGIS_API_KEY is not configured on backend server.",
            )
        if not provided_key or not hmac.compare_digest(provided_key.strip(), expected):
            raise HttpServiceError(
                401,
                "UNAUTHORIZED",
                "Missing or invalid X-API-Key header.",
            )

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "service": "aegis-ai-backend",
            "allow_local_lab": self.settings.allow_local_lab,
            "gemini_model": self.settings.gemini_model,
        }

    def capabilities(self) -> dict[str, Any]:
        caps = detect_tool_capabilities()
        return {
            "ok": True,
            "allow_local_lab": self.settings.allow_local_lab,
            "gemini_model": self.settings.gemini_model,
            "limits": {
                "max_concurrent_jobs": self.settings.max_concurrent_jobs,
                "hard_max_duration_sec": self.settings.hard_max_duration_sec,
                "hard_max_ports": self.settings.hard_max_ports,
                "hard_max_depth": self.settings.hard_max_depth,
                "hard_max_concurrency": self.settings.hard_max_concurrency,
            },
            **caps,
        }

    def list_profiles(self) -> dict[str, Any]:
        return {"ok": True, "profiles": list_profiles_payload()}

    def create_job(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise HttpServiceError(400, "INVALID_PAYLOAD", "Request body must be a JSON object.")

        if payload.get("authorization_confirmed") is not True:
            raise HttpServiceError(
                400,
                "AUTHORIZATION_REQUIRED",
                "Explicit legal authorization confirmation (authorization_confirmed: true) is required before scanning.",
            )

        raw_target = str(payload.get("target") or "").strip()
        profile_id = str(payload.get("profile_id") or "standard_audit").strip()
        resource_overrides = payload.get("resource_limits")
        if resource_overrides is not None and not isinstance(resource_overrides, dict):
            raise HttpServiceError(400, "INVALID_LIMITS", "resource_limits must be an object.")

        allow_lab = self.settings.allow_local_lab
        try:
            target = validate_target(raw_target, allow_local_lab=allow_lab)
            profile, limits = resolve_resource_limits(profile_id, resource_overrides, self.settings)
        except ValueError as exc:
            raise HttpServiceError(400, "VALIDATION_ERROR", str(exc)) from exc

        steps = [
            (STEP_PHASE_MAP.get(s, 3), s, STEP_TOOL_MAP.get(s, s))
            for s in profile.steps
        ]

        job_id = self.db.create_job(
            target_input=raw_target,
            normalized_host=target.host,
            base_url=target.base_url,
            profile_id=profile.id,
            resource_limits=limits,
            authorization_confirmed=True,
            allow_local_lab=target.local_lab_permitted,
            steps=steps,
        )
        job = self.db.get_job(job_id)
        return {"ok": True, "job": job}

    def list_jobs(self, limit: int = 30) -> dict[str, Any]:
        return {"ok": True, "jobs": self.db.list_jobs(limit=limit)}

    def get_job(self, job_id: str) -> dict[str, Any]:
        job = self.db.get_job(job_id)
        if not job:
            raise HttpServiceError(404, "JOB_NOT_FOUND", f"Job '{job_id}' was not found.")
        return {"ok": True, "job": job}

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        job = self.db.request_cancel(job_id)
        if not job:
            raise HttpServiceError(404, "JOB_NOT_FOUND", f"Job '{job_id}' was not found.")
        return {"ok": True, "job": job}

    def export_report(self, job_id: str, fmt: str = "json") -> tuple[str, str | bytes, str]:
        job = self.db.get_job(job_id)
        if not job:
            raise HttpServiceError(404, "JOB_NOT_FOUND", f"Job '{job_id}' was not found.")
        fmt_clean = (fmt or "json").strip().lower()
        safe_host = "".join(c if c.isalnum() or c in ".-_" else "_" for c in job["normalized_host"])
        if fmt_clean == "csv":
            return "text/csv; charset=utf-8", build_csv_report(job), f"aegis-report-{safe_host}.csv"
        if fmt_clean == "html":
            return "text/html; charset=utf-8", build_html_report(job), f"aegis-report-{safe_host}.html"
        import json
        return (
            "application/json; charset=utf-8",
            json.dumps(build_json_report(job), ensure_ascii=False, indent=2),
            f"aegis-report-{safe_host}.json",
        )
