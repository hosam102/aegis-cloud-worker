from __future__ import annotations

import threading
import time
from typing import Any

from .config import Settings
from .database import JobDatabase
from .evidence_engine import evaluate_evidence
from .profiles import PROFILES
from .ssrf_guard import validate_target
from .tool_runners import (
    detect_tool_capabilities,
    execute_dns_recon,
    execute_path_audit,
    execute_port_scan,
    execute_safe_verification,
    execute_tls_audit,
    execute_web_surface_audit,
)


class ScanWorker:
    """Persistent queue-backed worker executing real security scan steps."""

    def __init__(self, db: JobDatabase, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._active_lock = threading.Lock()
        self._active_jobs = 0

    def start(self) -> None:
        self.db.recover_interrupted_jobs()
        if self._threads:
            return
        num_workers = max(1, min(self.settings.max_concurrent_jobs, 4))
        for idx in range(num_workers):
            t = threading.Thread(target=self._worker_loop, name=f"aegis-worker-{idx}", daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            job = self.db.claim_next_queued_job()
            if not job:
                self._stop_event.wait(0.35)
                continue
            with self._active_lock:
                self._active_jobs += 1
            try:
                self.execute_job(job)
            except Exception as exc:
                self.db.finalize_job(
                    job["id"],
                    "Failed",
                    limitations=[f"Unhandled worker execution error: {exc}"],
                    error_message=str(exc),
                )
            finally:
                with self._active_lock:
                    self._active_jobs -= 1

    def execute_job(self, job: dict[str, Any]) -> None:
        job_id = job["id"]
        profile = PROFILES[job["profile_id"]]
        limits = job["resource_limits"]
        allow_lab = bool(job["allow_local_lab"]) or self.settings.allow_local_lab

        def is_cancelled() -> bool:
            return self._stop_event.is_set() or self.db.is_cancel_requested(job_id)

        try:
            target = validate_target(job["target_input"], allow_local_lab=allow_lab)
        except ValueError as err:
            self.db.finalize_job(job_id, "Failed", limitations=[str(err)], error_message=str(err))
            return

        capabilities = detect_tool_capabilities()
        recorded_runs: list[dict[str, Any]] = []
        web_ctx: dict[str, Any] = {"reachable": False}
        job_start = time.monotonic()
        max_duration = int(limits.get("max_duration_sec", 180))

        def save_runs(step_name: str, runs: list[dict[str, Any]]) -> None:
            for r in runs:
                run_id = self.db.record_tool_run(
                    job_id=job_id,
                    phase=r["phase"],
                    tool_name=r["tool_name"],
                    tool_available=r["tool_available"],
                    tool_version=r["tool_version"],
                    command=r["command"],
                    exit_code=r["exit_code"],
                    duration_ms=r["duration_ms"],
                    raw_stdout=r["raw_stdout"],
                    raw_stderr=r["raw_stderr"],
                    parsed_summary=r["parsed_summary"],
                    error_reason=r.get("error_reason"),
                )
                r_copy = dict(r)
                r_copy["id"] = run_id
                recorded_runs.append(r_copy)

        step_phase_map = {
            "dns_recon": 1,
            "port_scan": 2,
            "tls_audit": 3,
            "web_surface": 3,
            "path_audit": 3,
            "safe_poc": 4,
        }

        limitations: list[str] = []
        if target.local_lab_permitted:
            limitations.append(
                f"Controlled Local Lab Mode enabled (ALLOW_LOCAL_LAB=true) for target {target.host}."
            )

        for step_name in profile.steps:
            if is_cancelled():
                self.db.finalize_job(
                    job_id,
                    "Cancelled",
                    limitations=limitations + ["Job cancelled by operator."],
                    error_message="Cancelled by user.",
                )
                return

            if (time.monotonic() - job_start) > max_duration:
                limitations.append(f"Job stopped after exceeding max_duration_sec={max_duration}s.")
                self.db.update_step_status(job_id, step_name, "skipped", summary="Max job duration exceeded")
                continue

            phase = step_phase_map.get(step_name, 3)
            self.db.update_step_status(job_id, step_name, "running", summary="Executing...", phase=phase)

            runs: list[dict[str, Any]] = []
            if step_name == "dns_recon":
                runs = execute_dns_recon(target, limits, capabilities, is_cancelled)
            elif step_name == "port_scan":
                runs = execute_port_scan(target, limits, capabilities, is_cancelled)
            elif step_name == "tls_audit":
                runs = execute_tls_audit(target, limits, capabilities, is_cancelled)
            elif step_name == "web_surface":
                runs, web_ctx = execute_web_surface_audit(target, limits, capabilities, is_cancelled)
            elif step_name == "path_audit":
                runs = execute_path_audit(target, limits, capabilities, web_ctx, is_cancelled)
            elif step_name == "safe_poc":
                runs = execute_safe_verification(target, limits, capabilities, web_ctx, is_cancelled)

            if is_cancelled():
                save_runs(step_name, runs)
                self.db.finalize_job(
                    job_id,
                    "Cancelled",
                    limitations=limitations + ["Job cancelled during execution."],
                    error_message="Cancelled by user.",
                )
                return

            save_runs(step_name, runs)
            any_ok = any(r["tool_available"] and r["exit_code"] in (0, None) for r in runs)
            step_status = "completed" if any_ok else "completed"
            summary_tools = ", ".join(
                f"{r['tool_name']}:{'OK' if r['tool_available'] else 'UNAVAILABLE'}" for r in runs
            )
            self.db.update_step_status(job_id, step_name, step_status, summary=summary_tools)

        # Evidence Evaluation (Phase 5 Synthesis)
        findings, eval_limitations = evaluate_evidence(target, recorded_runs)
        limitations.extend(eval_limitations)
        self.db.insert_findings(job_id, findings)
        self.db.finalize_job(job_id, "Completed", limitations=limitations)
