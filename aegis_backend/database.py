from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class JobDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    target_input TEXT NOT NULL,
                    normalized_host TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    resource_limits_json TEXT NOT NULL,
                    authorization_confirmed INTEGER NOT NULL,
                    allow_local_lab INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    progress_pct INTEGER NOT NULL DEFAULT 0,
                    current_phase INTEGER NOT NULL DEFAULT 0,
                    current_step TEXT NOT NULL DEFAULT '',
                    error_message TEXT,
                    limitations_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS job_steps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    step_order INTEGER NOT NULL,
                    phase INTEGER NOT NULL,
                    step_name TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    summary TEXT DEFAULT '',
                    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS tool_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    phase INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    tool_available INTEGER NOT NULL,
                    tool_version TEXT NOT NULL DEFAULT '',
                    command TEXT NOT NULL,
                    exit_code INTEGER,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    executed_at TEXT NOT NULL,
                    raw_stdout TEXT NOT NULL DEFAULT '',
                    raw_stderr TEXT NOT NULL DEFAULT '',
                    parsed_summary_json TEXT NOT NULL DEFAULT '{}',
                    error_reason TEXT,
                    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id TEXT NOT NULL,
                    finding_code TEXT NOT NULL,
                    phase INTEGER NOT NULL,
                    title_ar TEXT NOT NULL,
                    title_en TEXT NOT NULL,
                    category TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss_score REAL NOT NULL DEFAULT 0.0,
                    cwe_id TEXT NOT NULL DEFAULT '',
                    cve_ids_json TEXT NOT NULL DEFAULT '[]',
                    port_or_endpoint TEXT NOT NULL DEFAULT '',
                    tool_run_id INTEGER,
                    tool_name TEXT NOT NULL,
                    raw_evidence_snippet TEXT NOT NULL DEFAULT '',
                    verification_basis TEXT NOT NULL DEFAULT '',
                    triage_note TEXT NOT NULL DEFAULT '',
                    remediation_ar TEXT NOT NULL DEFAULT '',
                    remediation_en TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE,
                    FOREIGN KEY (tool_run_id) REFERENCES tool_runs(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs(status, created_at);
                CREATE INDEX IF NOT EXISTS idx_steps_job ON job_steps(job_id, step_order);
                CREATE INDEX IF NOT EXISTS idx_tools_job ON tool_runs(job_id, phase);
                CREATE INDEX IF NOT EXISTS idx_findings_job ON findings(job_id, phase);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def recover_interrupted_jobs(self) -> int:
        """Marks jobs stuck in Running from an unexpected crash as Failed so the UI never hangs."""
        with self._lock:
            now = utc_now_iso()
            cur = self._conn.execute(
                """
                UPDATE jobs
                SET status = 'Failed',
                    error_message = 'Job execution was interrupted by a backend worker restart before completion.',
                    finished_at = ?
                WHERE status = 'Running'
                """,
                (now,),
            )
            self._conn.execute(
                """
                UPDATE job_steps
                SET status = 'failed', finished_at = ?
                WHERE status = 'running'
                """,
                (now,),
            )
            self._conn.commit()
            return cur.rowcount

    def create_job(
        self,
        *,
        target_input: str,
        normalized_host: str,
        base_url: str,
        profile_id: str,
        resource_limits: dict[str, int],
        authorization_confirmed: bool,
        allow_local_lab: bool,
        steps: list[tuple[int, str, str]],
    ) -> str:
        job_id = str(uuid.uuid4())
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    id, target_input, normalized_host, base_url, profile_id,
                    resource_limits_json, authorization_confirmed, allow_local_lab,
                    status, progress_pct, current_phase, current_step, limitations_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Queued', 0, 0, 'Queued for execution', '[]', ?)
                """,
                (
                    job_id,
                    target_input,
                    normalized_host,
                    base_url,
                    profile_id,
                    json.dumps(resource_limits),
                    1 if authorization_confirmed else 0,
                    1 if allow_local_lab else 0,
                    now,
                ),
            )
            for idx, (phase, step_name, tool_name) in enumerate(steps, start=1):
                self._conn.execute(
                    """
                    INSERT INTO job_steps (job_id, step_order, phase, step_name, tool_name, status)
                    VALUES (?, ?, ?, ?, ?, 'pending')
                    """,
                    (job_id, idx, phase, step_name, tool_name),
                )
            self._conn.commit()
        return job_id

    def claim_next_queued_job(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE status = 'Queued' AND cancel_requested = 0 ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            now = utc_now_iso()
            cur = self._conn.execute(
                """
                UPDATE jobs
                SET status = 'Running', started_at = ?, current_step = 'Initializing worker context'
                WHERE id = ? AND status = 'Queued'
                """,
                (now, row["id"]),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            return self.get_job(row["id"])

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT cancel_requested, status FROM jobs WHERE id = ?",
                (job_id,),
            ).fetchone()
            if not row:
                return True
            return bool(row["cancel_requested"]) or row["status"] == "Cancelled"

    def request_cancel(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            now = utc_now_iso()
            if row["status"] == "Queued":
                self._conn.execute(
                    """
                    UPDATE jobs
                    SET cancel_requested = 1, status = 'Cancelled', finished_at = ?, current_step = 'Cancelled before execution'
                    WHERE id = ?
                    """,
                    (now, job_id),
                )
                self._conn.execute(
                    "UPDATE job_steps SET status = 'cancelled' WHERE job_id = ? AND status = 'pending'",
                    (job_id,),
                )
            elif row["status"] == "Running":
                self._conn.execute(
                    "UPDATE jobs SET cancel_requested = 1, current_step = 'Cancellation requested...' WHERE id = ?",
                    (job_id,),
                )
            self._conn.commit()
            return self.get_job(job_id)

    def update_step_status(
        self,
        job_id: str,
        step_name: str,
        status: str,
        *,
        summary: str = "",
        phase: int | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            if status == "running":
                self._conn.execute(
                    "UPDATE job_steps SET status = ?, started_at = ?, summary = ? WHERE job_id = ? AND step_name = ?",
                    (status, now, summary, job_id, step_name),
                )
                if phase is not None:
                    self._conn.execute(
                        "UPDATE jobs SET current_phase = ?, current_step = ? WHERE id = ?",
                        (phase, step_name, job_id),
                    )
            else:
                self._conn.execute(
                    "UPDATE job_steps SET status = ?, finished_at = ?, summary = ? WHERE job_id = ? AND step_name = ?",
                    (status, now, summary, job_id, step_name),
                )
            self._recalculate_progress(job_id)
            self._conn.commit()

    def _recalculate_progress(self, job_id: str) -> None:
        rows = self._conn.execute(
            "SELECT status FROM job_steps WHERE job_id = ?",
            (job_id,),
        ).fetchall()
        if not rows:
            return
        terminal = {"completed", "unavailable", "failed", "skipped", "cancelled"}
        done_count = sum(1 for r in rows if r["status"] in terminal)
        pct = int(round((done_count / len(rows)) * 100))
        self._conn.execute("UPDATE jobs SET progress_pct = ? WHERE id = ?", (pct, job_id))

    def finalize_job(
        self,
        job_id: str,
        status: str,
        *,
        limitations: list[str],
        error_message: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            if status == "Cancelled":
                self._conn.execute(
                    "UPDATE job_steps SET status = 'cancelled', finished_at = ? WHERE job_id = ? AND status IN ('pending', 'running')",
                    (now, job_id),
                )
            self._recalculate_progress(job_id)
            progress_override = 100 if status == "Completed" else None
            if progress_override is not None:
                self._conn.execute(
                    """
                    UPDATE jobs
                    SET status = ?, progress_pct = ?, current_step = ?, error_message = ?, limitations_json = ?, finished_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        progress_override,
                        status,
                        error_message,
                        json.dumps(limitations, ensure_ascii=False),
                        now,
                        job_id,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE jobs
                    SET status = ?, current_step = ?, error_message = ?, limitations_json = ?, finished_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        status,
                        error_message,
                        json.dumps(limitations, ensure_ascii=False),
                        now,
                        job_id,
                    ),
                )
            self._conn.commit()

    def record_tool_run(
        self,
        *,
        job_id: str,
        phase: int,
        tool_name: str,
        tool_available: bool,
        tool_version: str,
        command: str,
        exit_code: int | None,
        duration_ms: int,
        raw_stdout: str,
        raw_stderr: str,
        parsed_summary: dict[str, Any],
        error_reason: str | None = None,
    ) -> int:
        now = utc_now_iso()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO tool_runs (
                    job_id, phase, tool_name, tool_available, tool_version,
                    command, exit_code, duration_ms, executed_at,
                    raw_stdout, raw_stderr, parsed_summary_json, error_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    phase,
                    tool_name,
                    1 if tool_available else 0,
                    tool_version,
                    command,
                    exit_code,
                    duration_ms,
                    now,
                    raw_stdout,
                    raw_stderr,
                    json.dumps(parsed_summary, ensure_ascii=False),
                    error_reason,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def insert_findings(self, job_id: str, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        now = utc_now_iso()
        with self._lock:
            for item in findings:
                self._conn.execute(
                    """
                    INSERT INTO findings (
                        job_id, finding_code, phase, title_ar, title_en, category,
                        classification, severity, cvss_score, cwe_id, cve_ids_json,
                        port_or_endpoint, tool_run_id, tool_name, raw_evidence_snippet,
                        verification_basis, triage_note, remediation_ar, remediation_en, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job_id,
                        item["finding_code"],
                        int(item["phase"]),
                        item["title_ar"],
                        item["title_en"],
                        item["category"],
                        item["classification"],
                        item["severity"],
                        float(item.get("cvss_score", 0.0)),
                        item.get("cwe_id", ""),
                        json.dumps(item.get("cve_ids", []), ensure_ascii=False),
                        item.get("port_or_endpoint", ""),
                        item.get("tool_run_id"),
                        item["tool_name"],
                        item.get("raw_evidence_snippet", ""),
                        item.get("verification_basis", ""),
                        item.get("triage_note", ""),
                        item.get("remediation_ar", ""),
                        item.get("remediation_en", ""),
                        now,
                    ),
                )
            self._conn.commit()

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            steps = self._conn.execute(
                "SELECT * FROM job_steps WHERE job_id = ? ORDER BY step_order ASC",
                (job_id,),
            ).fetchall()
            tool_runs = self._conn.execute(
                "SELECT * FROM tool_runs WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
            findings = self._conn.execute(
                "SELECT * FROM findings WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()

        return {
            "id": row["id"],
            "target_input": row["target_input"],
            "normalized_host": row["normalized_host"],
            "base_url": row["base_url"],
            "profile_id": row["profile_id"],
            "resource_limits": json.loads(row["resource_limits_json"]),
            "authorization_confirmed": bool(row["authorization_confirmed"]),
            "allow_local_lab": bool(row["allow_local_lab"]),
            "status": row["status"],
            "progress_pct": row["progress_pct"],
            "current_phase": row["current_phase"],
            "current_step": row["current_step"],
            "error_message": row["error_message"],
            "limitations": json.loads(row["limitations_json"]),
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "cancel_requested": bool(row["cancel_requested"]),
            "steps": [
                {
                    "step_order": s["step_order"],
                    "phase": s["phase"],
                    "step_name": s["step_name"],
                    "tool_name": s["tool_name"],
                    "status": s["status"],
                    "started_at": s["started_at"],
                    "finished_at": s["finished_at"],
                    "summary": s["summary"],
                }
                for s in steps
            ],
            "tool_runs": [
                {
                    "id": t["id"],
                    "phase": t["phase"],
                    "tool_name": t["tool_name"],
                    "tool_available": bool(t["tool_available"]),
                    "tool_version": t["tool_version"],
                    "command": t["command"],
                    "exit_code": t["exit_code"],
                    "duration_ms": t["duration_ms"],
                    "executed_at": t["executed_at"],
                    "raw_stdout": t["raw_stdout"],
                    "raw_stderr": t["raw_stderr"],
                    "parsed_summary": json.loads(t["parsed_summary_json"]),
                    "error_reason": t["error_reason"],
                }
                for t in tool_runs
            ],
            "findings": [
                {
                    "id": f["id"],
                    "finding_code": f["finding_code"],
                    "phase": f["phase"],
                    "title_ar": f["title_ar"],
                    "title_en": f["title_en"],
                    "category": f["category"],
                    "classification": f["classification"],
                    "severity": f["severity"],
                    "cvss_score": f["cvss_score"],
                    "cwe_id": f["cwe_id"],
                    "cve_ids": json.loads(f["cve_ids_json"]),
                    "port_or_endpoint": f["port_or_endpoint"],
                    "tool_run_id": f["tool_run_id"],
                    "tool_name": f["tool_name"],
                    "raw_evidence_snippet": f["raw_evidence_snippet"],
                    "verification_basis": f["verification_basis"],
                    "triage_note": f["triage_note"],
                    "remediation_ar": f["remediation_ar"],
                    "remediation_en": f["remediation_en"],
                    "created_at": f["created_at"],
                }
                for f in findings
            ],
        }

    def list_jobs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT j.*,
                    (SELECT COUNT(*) FROM findings f WHERE f.job_id = j.id) AS findings_count,
                    (SELECT COUNT(*) FROM findings f WHERE f.job_id = j.id AND f.classification = 'VERIFIED') AS verified_count
                FROM jobs j
                ORDER BY j.created_at DESC
                LIMIT ?
                """,
                (max(1, min(100, limit)),),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "target_input": r["target_input"],
                "normalized_host": r["normalized_host"],
                "base_url": r["base_url"],
                "profile_id": r["profile_id"],
                "status": r["status"],
                "progress_pct": r["progress_pct"],
                "current_phase": r["current_phase"],
                "current_step": r["current_step"],
                "allow_local_lab": bool(r["allow_local_lab"]),
                "findings_count": r["findings_count"],
                "verified_count": r["verified_count"],
                "created_at": r["created_at"],
                "finished_at": r["finished_at"],
            }
            for r in rows
        ]
