from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from .profiles import PROFILES


SIGN_OFF_LINE = (
    "تم التدقيق والاعتماد الهندسي بواسطة: المهندس حسام مرزح | "
    "Audited & Engineered by Eng. Hosam Marzah — AEGIS-AI Autonomous Security Platform"
)


def build_json_report(job: dict[str, Any]) -> dict[str, Any]:
    profile = PROFILES.get(job["profile_id"])
    counts = {
        "VERIFIED": 0,
        "OBSERVED": 0,
        "POTENTIAL": 0,
        "INCONCLUSIVE": 0,
        "FALSE POSITIVE": 0,
    }
    for f in job.get("findings", []):
        cls = f.get("classification", "OBSERVED")
        counts[cls] = counts.get(cls, 0) + 1

    return {
        "report_metadata": {
            "platform": "AEGIS-AI Security Auditing Platform",
            "ai_engine": "محرك إيجيس العصبي المُدرَّب (AEGIS-NeuralSec v2.5)",
            "sign_off": SIGN_OFF_LINE,
            "job_id": job["id"],
            "status": job["status"],
            "created_at": job["created_at"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
        },
        "target_scope": {
            "target_input": job["target_input"],
            "normalized_host": job["normalized_host"],
            "base_url": job["base_url"],
            "profile_id": job["profile_id"],
            "profile_name_ar": profile.name_ar if profile else job["profile_id"],
            "profile_name_en": profile.name_en if profile else job["profile_id"],
            "resource_limits": job["resource_limits"],
            "allow_local_lab": job["allow_local_lab"],
            "authorization_confirmed": job["authorization_confirmed"],
        },
        "classification_summary": counts,
        "limitations_and_inconclusive": job.get("limitations", []),
        "findings": job.get("findings", []),
        "verbatim_raw_logs": [
            {
                "tool_run_id": tr["id"],
                "phase": tr["phase"],
                "tool_name": tr["tool_name"],
                "tool_available": tr["tool_available"],
                "tool_version": tr["tool_version"],
                "command": tr["command"],
                "executed_at": tr["executed_at"],
                "exit_code": tr["exit_code"],
                "duration_ms": tr["duration_ms"],
                "error_reason": tr["error_reason"],
                "raw_stdout": tr["raw_stdout"],
                "raw_stderr": tr["raw_stderr"],
            }
            for tr in job.get("tool_runs", [])
        ],
    }


def _csv_safe(value: Any) -> str:
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def build_csv_report(job: dict[str, Any]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Finding Code",
            "Phase",
            "Classification",
            "Severity",
            "CVSS",
            "CWE",
            "Title (AR)",
            "Title (EN)",
            "Endpoint / Port",
            "Tool Name",
            "Tool Run ID",
            "Verification Basis",
            "Raw Evidence Snippet",
            "Remediation (EN)",
        ]
    )
    for f in job.get("findings", []):
        writer.writerow(
            [
                _csv_safe(f["finding_code"]),
                f["phase"],
                _csv_safe(f["classification"]),
                _csv_safe(f["severity"]),
                f["cvss_score"],
                _csv_safe(f["cwe_id"]),
                _csv_safe(f["title_ar"]),
                _csv_safe(f["title_en"]),
                _csv_safe(f["port_or_endpoint"]),
                _csv_safe(f["tool_name"]),
                f["tool_run_id"],
                _csv_safe(f["verification_basis"]),
                _csv_safe(f["raw_evidence_snippet"]),
                _csv_safe(f["remediation_en"]),
            ]
        )
    return output.getvalue()


def build_html_report(job: dict[str, Any]) -> str:
    data = build_json_report(job)
    counts = data["classification_summary"]

    def esc(val: Any) -> str:
        return html.escape(str(val if val is not None else ""))

    finding_rows = []
    for f in data["findings"]:
        finding_rows.append(
            f"""
            <div class="card">
              <div class="card-head">
                <span class="badge cls-{esc(f['classification'].lower().replace(' ', '-'))}">{esc(f['classification'])}</span>
                <span class="badge sev">{esc(f['severity'])} (CVSS {esc(f['cvss_score'])})</span>
                <span class="mono">{esc(f['finding_code'])} · {esc(f['tool_name'])} (#{esc(f['tool_run_id'])})</span>
              </div>
              <h3>{esc(f['title_ar'])} — {esc(f['title_en'])}</h3>
              <p><strong>Endpoint/Port:</strong> <code dir="ltr">{esc(f['port_or_endpoint'])}</code> | <strong>CWE:</strong> {esc(f['cwe_id'] or 'N/A')}</p>
              <p><strong>Verification Basis:</strong> {esc(f['verification_basis'])}</p>
              <p><strong>Triage Note:</strong> {esc(f['triage_note'])}</p>
              <pre dir="ltr">{esc(f['raw_evidence_snippet'])}</pre>
              <p><strong>Remediation:</strong> {esc(f['remediation_ar'])}<br/><em>{esc(f['remediation_en'])}</em></p>
            </div>
            """
        )

    raw_log_blocks = []
    for tr in data["verbatim_raw_logs"]:
        raw_log_blocks.append(
            f"""
            <div class="log-block">
              <div class="log-head">
                <strong>#{esc(tr['tool_run_id'])} · {esc(tr['tool_name'])}</strong>
                <span>Phase {esc(tr['phase'])} | Available: {esc(tr['tool_available'])} | Exit Code: {esc(tr['exit_code'])} | {esc(tr['duration_ms'])}ms | {esc(tr['executed_at'])}</span>
              </div>
              <div class="cmd" dir="ltr">$ {esc(tr['command'])}</div>
              {f'<div class="err">Reason: {esc(tr["error_reason"])}</div>' if tr["error_reason"] else ''}
              <pre dir="ltr">{esc(tr['raw_stdout'] or '(empty stdout)')}</pre>
              {f'<pre dir="ltr" class="stderr">{esc(tr["raw_stderr"])}</pre>' if tr["raw_stderr"] else ''}
            </div>
            """
        )

    lims_html = "".join(f"<li>{esc(lim)}</li>" for lim in data["limitations_and_inconclusive"]) or "<li>No scan limitations reported.</li>"

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <title>AEGIS-AI Audit Report — {esc(job['normalized_host'])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; line-height: 1.6; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 32px; }}
    h1, h2 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }}
    .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; background: #f1f5f9; padding: 16px; border-radius: 8px; margin-bottom: 24px; }}
    .summary {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }}
    .stat {{ padding: 10px 16px; border-radius: 8px; border: 1px solid #cbd5e1; background: #fff; font-weight: 700; }}
    .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin-bottom: 16px; page-break-inside: avoid; }}
    .card-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }}
    .badge {{ padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; font-family: monospace; }}
    .cls-verified {{ background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }}
    .cls-observed {{ background: #e0f2fe; color: #075985; border: 1px solid #7dd3fc; }}
    .cls-potential {{ background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }}
    .cls-inconclusive {{ background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }}
    .cls-false-positive {{ background: #dcfce7; color: #166534; border: 1px solid #86efac; }}
    .sev {{ background: #0f172a; color: #fff; }}
    pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }}
    .stderr {{ background: #3f1d1d; color: #fecaca; }}
    .log-block {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; margin-bottom: 12px; background: #f8fafc; }}
    .log-head {{ display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; font-size: 13px; margin-bottom: 6px; }}
    .cmd {{ font-family: monospace; font-size: 12px; color: #0369a1; margin-bottom: 6px; }}
    .err {{ font-family: monospace; font-size: 12px; color: #b91c1c; margin-bottom: 6px; }}
    .footer {{ margin-top: 32px; padding-top: 16px; border-top: 2px solid #0f172a; text-align: center; font-weight: 700; color: #0f172a; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>AEGIS-AI — التقرير الأمني الموثق بالأدلة الحقيقية</h1>
    <div class="meta">
      <div><strong>Job ID:</strong><br/><code>{esc(job['id'])}</code></div>
      <div><strong>Target:</strong><br/><code dir="ltr">{esc(job['base_url'])}</code></div>
      <div><strong>Profile:</strong><br/>{esc(data['target_scope']['profile_name_ar'])}</div>
      <div><strong>AI Engine:</strong><br/>{esc(data['report_metadata']['ai_engine'])}</div>
      <div><strong>Status:</strong><br/>{esc(job['status'])} ({esc(job['progress_pct'])}%)</div>
    </div>

    <div class="summary">
      <div class="stat">VERIFIED: {counts['VERIFIED']}</div>
      <div class="stat">OBSERVED: {counts['OBSERVED']}</div>
      <div class="stat">POTENTIAL: {counts['POTENTIAL']}</div>
      <div class="stat">INCONCLUSIVE: {counts['INCONCLUSIVE']}</div>
      <div class="stat">FALSE POSITIVE: {counts['FALSE POSITIVE']}</div>
    </div>

    <h2>قيود الفحص والأدوات غير المتوفرة (Limitations &amp; Inconclusive Context)</h2>
    <ul>{lims_html}</ul>

    <h2>النتائج والأدلة المصنفة (Classified Findings)</h2>
    {''.join(finding_rows) or '<p>No findings recorded for this scan scope.</p>'}

    <h2>الملحق: السجلات الخام الحرفية (Appendix: Verbatim Raw Logs)</h2>
    {''.join(raw_log_blocks)}

    <div class="footer">{esc(SIGN_OFF_LINE)}</div>
  </div>
</body>
</html>"""
