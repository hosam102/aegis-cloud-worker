from __future__ import annotations

import re
from typing import Any

from .ssrf_guard import ValidatedTarget


#Strict Scientific Evidence Classifications:
# - VERIFIED: Directly reproduced and proven by non-destructive tool verification or direct artifact inspection.
# - OBSERVED: Factual surface observation directly recorded in raw tool output (port open, DNS record, header banner).
# - POTENTIAL: Heuristic indicator (e.g., server software version banner or ML triage) WITHOUT exploit proof.
# - INCONCLUSIVE: Scan interrupted, timed out, soft-404 ambiguous, or required external scanner unavailable.
# - FALSE POSITIVE: Disproven candidate (e.g., Soft-404 catch-all matched non-existent canary).

OUTDATED_BANNER_SIGNATURES: tuple[tuple[str, str, str, float, str], ...] = (
    (r"(?i)apache/2\.4\.([0-9]|1[0-9]|2[0-9]|3[0-9]|4[0-9])\b", "Apache HTTP Server < 2.4.50", "CWE-22 / CWE-787", 6.5, "Banner indicates legacy Apache 2.4.x series; exact patch level & backports must be confirmed locally."),
    (r"(?i)nginx/1\.(1[0-9]|20)\.", "Nginx Legacy 1.x Branch", "CWE-400", 5.3, "Banner indicates older Nginx 1.x version; OS vendor backports may mitigate CVEs."),
    (r"(?i)php/7\.[0-4]\.", "End-of-Life PHP 7.x Banner", "CWE-1104", 6.8, "X-Powered-By/Server advertises PHP 7.x; requires authenticated package verification."),
    (r"(?i)werkzeug/([0-2]\.|3\.0\.[0-2])", "Flask/Werkzeug Development Server Banner", "CWE-200", 5.3, "HTTP Server banner reveals Python Werkzeug; verify whether debug mode is disabled in production."),
)


def evaluate_evidence(
    target: ValidatedTarget,
    tool_runs_with_ids: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    findings: list[dict[str, Any]] = []
    limitations: list[str] = []
    counter = 1

    def next_code() -> str:
        nonlocal counter
        code = f"AEGIS-{counter:03d}"
        counter += 1
        return code

    # Track unavailable tools transparently
    unavailable_tools = sorted(
        {tr["tool_name"] for tr in tool_runs_with_ids if not tr["tool_available"]}
    )
    if unavailable_tools:
        limitations.append(
            f"External scanners unavailable in current runtime PATH: {', '.join(unavailable_tools)}. "
            "Built-in Python & OpenSSL real probes were executed where applicable; missing tools were not simulated."
        )

    for tr in tool_runs_with_ids:
        tname = tr["tool_name"]
        tid = tr["id"]
        phase = tr["phase"]
        summary = tr.get("parsed_summary") or {}

        if not tr["tool_available"]:
            continue

        if tr.get("error_reason") and "TIMEOUT" in str(tr["error_reason"]):
            limitations.append(f"Tool '{tname}' exceeded timeout during Phase {phase}: {tr['error_reason']}")
            findings.append(
                {
                    "finding_code": next_code(),
                    "phase": phase,
                    "title_ar": f"انتهاء المهلة الزمنية لأداة {tname}",
                    "title_en": f"{tname} Execution Timed Out (Inconclusive)",
                    "category": "Scan Limitation",
                    "classification": "INCONCLUSIVE",
                    "severity": "Info",
                    "cvss_score": 0.0,
                    "cwe_id": "",
                    "cve_ids": [],
                    "port_or_endpoint": target.base_url,
                    "tool_run_id": tid,
                    "tool_name": tname,
                    "raw_evidence_snippet": tr["error_reason"],
                    "verification_basis": "Subprocess watchdog terminated execution after reaching profile timeout limit.",
                    "triage_note": "Increase request_timeout_sec or max_duration_sec if target latency is high.",
                    "remediation_ar": "إعادة تشغيل الفحص بمهلة زمنية أطول أو تقليل نطاق المنافذ.",
                    "remediation_en": "Re-run with higher timeout limits or narrower target scope.",
                }
            )
            continue

        # 1. DNS Findings
        if tname == "python_dns_doh" and not summary.get("is_local_or_ip"):
            a_recs = summary.get("a_records") or []
            spf = summary.get("spf")
            dmarc = summary.get("dmarc")
            findings.append(
                {
                    "finding_code": next_code(),
                    "phase": phase,
                    "title_ar": "ملاحظة سجلات DNS الحية للنطاق المستهدف",
                    "title_en": "Live DNS Infrastructure Records Observed",
                    "category": "DNS Reconnaissance",
                    "classification": "OBSERVED",
                    "severity": "Info",
                    "cvss_score": 0.0,
                    "cwe_id": "",
                    "cve_ids": [],
                    "port_or_endpoint": target.host,
                    "tool_run_id": tid,
                    "tool_name": tname,
                    "raw_evidence_snippet": f"A={a_recs}; MX={summary.get('mx_records')}; NS={summary.get('ns_records')}",
                    "verification_basis": "Directly returned by live DNS-over-HTTPS query (dns.google/resolve).",
                    "triage_note": "Baseline attack surface telemetry.",
                    "remediation_ar": "مراجعة السجلات الدورية والتأكد من عدم بقاء سجلات قديمة (Dangling DNS).",
                    "remediation_en": "Periodically audit DNS records to avoid dangling references.",
                }
            )
            if not spf or not dmarc:
                missing_mail = []
                if not spf:
                    missing_mail.append("SPF (v=spf1)")
                if not dmarc:
                    missing_mail.append("DMARC (_dmarc TXT)")
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"غياب سياسات حماية البريد الإلكتروني ({', '.join(missing_mail)})",
                        "title_en": f"Missing Email Authentication Policy ({', '.join(missing_mail)})",
                        "category": "Email & DNS Hardening",
                        "classification": "VERIFIED",
                        "severity": "Medium",
                        "cvss_score": 4.3,
                        "cwe_id": "CWE-290",
                        "cve_ids": [],
                        "port_or_endpoint": f"{target.host} TXT / _dmarc.{target.host}",
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": f"SPF={spf or 'None'} | DMARC={dmarc or 'None'}",
                        "verification_basis": "Live DoH TXT & _dmarc TXT queries completed with zero policy record found.",
                        "triage_note": "Directly verified via DNS TXT absence.",
                        "remediation_ar": "نشر سجلات TXT قياسية لسياسات SPF وDMARC (p=quarantine أو p=reject).",
                        "remediation_en": "Publish strict SPF and DMARC (p=quarantine/reject) TXT records.",
                    }
                )

        # 2. Open Ports Findings (OBSERVED only)
        if tname in ("nmap", "python_tcp_probe"):
            open_ports = summary.get("open_ports") or []
            if open_ports:
                ports_str = ", ".join(f"{p['port']}/{p['proto']} ({p['service']})" for p in open_ports)
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"رصد منافذ شبكة مفتوحة ({len(open_ports)} منفذ)",
                        "title_en": f"Open Network Ports Observed ({len(open_ports)} ports)",
                        "category": "Network Attack Surface",
                        "classification": "OBSERVED",
                        "severity": "Info",
                        "cvss_score": 0.0,
                        "cwe_id": "CWE-200",
                        "cve_ids": [],
                        "port_or_endpoint": ports_str[:180],
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": tr["raw_stdout"][:400],
                        "verification_basis": f"Confirmed TCP handshake via {tname}.",
                        "triage_note": "Open port is an attack surface observation, not an automatic vulnerability.",
                        "remediation_ar": "إغلاق أي منفذ غير ضروري عبر جدار الحماية (Firewall Allowlist).",
                        "remediation_en": "Restrict unneeded exposed ports behind firewall allowlists.",
                    }
                )

        # 3. TLS Certificate & Transport Findings
        if tname == "python_tls_inspector":
            if target.scheme == "http" and not summary.get("tls_enabled"):
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": "الخدمة تعمل عبر بروتوكول HTTP غير المشفر (Cleartext Transport)",
                        "title_en": "Unencrypted HTTP Transport Without Active TLS",
                        "category": "Transport Security",
                        "classification": "VERIFIED",
                        "severity": "High",
                        "cvss_score": 7.4,
                        "cwe_id": "CWE-319",
                        "cve_ids": [],
                        "port_or_endpoint": target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": tr["raw_stdout"][:300],
                        "verification_basis": f"Verified target scheme is http:// and TLS handshake on port {summary.get('port')} failed.",
                        "triage_note": "Plaintext HTTP exposes credentials and session tokens to interception.",
                        "remediation_ar": "تفعيل HTTPS باستخدام شهادة TLS موثوقة وإعادة توجيه HTTP إلى HTTPS بشكل دائم.",
                        "remediation_en": "Enable HTTPS with a valid TLS certificate and enforce permanent 301 HTTP->HTTPS redirects.",
                    }
                )
            elif summary.get("tls_enabled") and not summary.get("verified_chain"):
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": "فشل التحقق من سلسلة ثقة شهادة TLS",
                        "title_en": "TLS Certificate Trust / Validation Failure",
                        "category": "Transport Security",
                        "classification": "VERIFIED",
                        "severity": "Medium",
                        "cvss_score": 5.9,
                        "cwe_id": "CWE-295",
                        "cve_ids": [],
                        "port_or_endpoint": f"{target.host}:{summary.get('port')}",
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": summary.get("verification_error", tr["raw_stdout"][:300]),
                        "verification_basis": "Confirmed directly via Python SSL strict CA verification handshake.",
                        "triage_note": "Untrusted or expired certificates allow MiTM warnings and downgrade risks.",
                        "remediation_ar": "إصدار شهادة TLS صالحة وموقعة من جهة موثوقة مع كامل السلسلة الوسطية (Intermediate Chain).",
                        "remediation_en": "Install a valid CA-signed certificate covering target hostnames and intermediate chain.",
                    }
                )
            elif summary.get("tls_enabled") and summary.get("verified_chain"):
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"صحة شهادة TLS وبروتوكول {summary.get('protocol')}",
                        "title_en": f"Valid TLS Handshake Observed ({summary.get('protocol')})",
                        "category": "Transport Security",
                        "classification": "OBSERVED",
                        "severity": "Info",
                        "cvss_score": 0.0,
                        "cwe_id": "",
                        "cve_ids": [],
                        "port_or_endpoint": f"{target.host}:{summary.get('port')}",
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": tr["raw_stdout"][:350],
                        "verification_basis": "Verified CA trust chain & cipher suite via live TLS handshake.",
                        "triage_note": "Positive transport control observation.",
                        "remediation_ar": "الاستمرار في مراقبة تاريخ انتهاء الشهادة وتعطيل TLS 1.0/1.1.",
                        "remediation_en": "Monitor certificate expiry and disable legacy TLS 1.0/1.1 if enabled.",
                    }
                )

        # 4. HTTP Headers, Cookies, Banners & CORS
        if tname == "python_http_inspector":
            if not summary.get("reachable"):
                limitations.append(f"HTTP endpoint {target.base_url} was unreachable during web inspection.")
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": "تعذر الوصول لنقطة الويب أثناء الفحص",
                        "title_en": "HTTP Endpoint Unreachable (Inconclusive)",
                        "category": "Web Availability",
                        "classification": "INCONCLUSIVE",
                        "severity": "Info",
                        "cvss_score": 0.0,
                        "cwe_id": "",
                        "cve_ids": [],
                        "port_or_endpoint": target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": tr["raw_stderr"][:300],
                        "verification_basis": "HTTP GET returned connection/network error.",
                        "triage_note": "Verify service status or port number.",
                        "remediation_ar": "التأكد من عمل خادم الويب وإمكانية الوصول إليه من الشبكة المسموحة.",
                        "remediation_en": "Confirm target web service is running and reachable on the specified port.",
                    }
                )
                continue

            missing_hdrs = summary.get("missing_security_headers") or []
            if missing_hdrs:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"غياب ترويسات الحماية الأمنية للمتصفح ({len(missing_hdrs)} ترويسات)",
                        "title_en": f"Missing HTTP Security Headers ({', '.join(missing_hdrs)})",
                        "category": "Security Misconfiguration",
                        "classification": "VERIFIED",
                        "severity": "Medium" if ("content-security-policy" in missing_hdrs or "strict-transport-security" in missing_hdrs) else "Low",
                        "cvss_score": 5.3 if "content-security-policy" in missing_hdrs else 3.7,
                        "cwe_id": "CWE-693",
                        "cve_ids": [],
                        "port_or_endpoint": summary.get("final_url") or target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": f"HTTP {summary.get('status_code')} missing: {', '.join(missing_hdrs)}",
                        "verification_basis": "Directly verified from raw HTTP response headers returned by target.",
                        "triage_note": "Confirmed defense-in-depth hardening gap.",
                        "remediation_ar": "إضافة ترويسات Content-Security-Policy وStrict-Transport-Security وX-Frame-Options وX-Content-Type-Options وReferrer-Policy.",
                        "remediation_en": "Configure CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy on web server/reverse proxy.",
                    }
                )

            insecure_cookies = summary.get("insecure_cookies") or []
            if insecure_cookies:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": "ملفات تعريف الارتباط (Cookies) تفتقر لسمات الحماية",
                        "title_en": "Insecure Cookie Attributes Detected",
                        "category": "Session Management",
                        "classification": "VERIFIED",
                        "severity": "Medium",
                        "cvss_score": 5.4,
                        "cwe_id": "CWE-614",
                        "cve_ids": [],
                        "port_or_endpoint": summary.get("final_url") or target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": "; ".join(insecure_cookies),
                        "verification_basis": "Directly parsed from raw Set-Cookie response headers.",
                        "triage_note": "Cookies without HttpOnly/Secure/SameSite raise session hijacking & CSRF exposure.",
                        "remediation_ar": "تعيين HttpOnly وSecure وSameSite=Lax/Strict لجميع ملفات تعريف الارتباط الحساسة.",
                        "remediation_en": "Set HttpOnly, Secure, and SameSite attributes on all session cookies.",
                    }
                )

            if summary.get("cors_wildcard"):
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": "تفعيل سياسة CORS مفتوحة للجميع (Access-Control-Allow-Origin: *)",
                        "title_en": "Permissive Wildcard CORS Header Observed",
                        "category": "Access Control",
                        "classification": "OBSERVED",
                        "severity": "Low",
                        "cvss_score": 3.5,
                        "cwe_id": "CWE-942",
                        "cve_ids": [],
                        "port_or_endpoint": target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": "Access-Control-Allow-Origin: *",
                        "verification_basis": "Observed directly in HTTP response headers. Risk depends on whether sensitive non-public data is served.",
                        "triage_note": "Wildcard CORS on public static assets is benign; dangerous only on authenticated endpoints.",
                        "remediation_ar": "تقييد Access-Control-Allow-Origin بقائمة نطاقات موثوقة محددة للواجهات الحساسة.",
                        "remediation_en": "Restrict CORS origins to explicit trusted domains for authenticated/private endpoints.",
                    }
                )

            banner_combined = " | ".join(filter(None, [summary.get("server_banner", ""), summary.get("powered_by", "")]))
            if banner_combined:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"إفصاح ترويسات الخادم عن البنية التقنية ({banner_combined[:80]})",
                        "title_en": f"Server Technology Banner Observed ({banner_combined[:80]})",
                        "category": "Information Disclosure",
                        "classification": "OBSERVED",
                        "severity": "Low",
                        "cvss_score": 2.6,
                        "cwe_id": "CWE-200",
                        "cve_ids": [],
                        "port_or_endpoint": target.base_url,
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": f"Server={summary.get('server_banner')} | X-Powered-By={summary.get('powered_by')}",
                        "verification_basis": "Observed verbatim in HTTP Server / X-Powered-By response headers.",
                        "triage_note": "Banner disclosure is informational unless linked to verified vulnerable behavior.",
                        "remediation_ar": "إخفاء أرقام الإصدارات عبر server_tokens off أو إزالة ترويسة X-Powered-By.",
                        "remediation_en": "Suppress version banners (server_tokens off / remove X-Powered-By).",
                    }
                )
                # Strict rule: Banner version matching stays POTENTIAL (never VERIFIED!)
                for pat, comp, cwe, base_score, note in OUTDATED_BANNER_SIGNATURES:
                    if re.search(pat, banner_combined):
                        findings.append(
                            {
                                "finding_code": next_code(),
                                "phase": phase,
                                "title_ar": f"مؤشر أولي لنسخة برنامج قديمة في البانر: {comp}",
                                "title_en": f"Potential Legacy Software Version Indicated by Banner: {comp}",
                                "category": "Software Version Triage",
                                "classification": "POTENTIAL",
                                "severity": "Medium",
                                "cvss_score": base_score,
                                "cwe_id": cwe,
                                "cve_ids": [],
                                "port_or_endpoint": target.base_url,
                                "tool_run_id": tid,
                                "tool_name": tname,
                                "raw_evidence_snippet": banner_combined,
                                "verification_basis": "Header banner regex match ONLY — NOT proof of exploitability (unverified due to potential vendor backports).",
                                "triage_note": note,
                                "remediation_ar": "التحقق من سجل الحزم الفعلي على الخادم وترقية المكونات لأحدث إصدار مدعوم.",
                                "remediation_en": "Verify actual installed package patch level on host and upgrade to supported release.",
                            }
                        )

        # 5. Soft-404 Calibrated Path & Secret Exposure Findings
        if phase == 3 and tname == "python_safe_verifier":
            for exp in summary.get("verified_exposures") or []:
                is_env_or_git = exp["path"] in ("/.env", "/.git/HEAD", "/.git/config")
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"كشف ملف حساس أو توثيق داخلي متاح للعموم ({exp['path']})",
                        "title_en": f"Verified Sensitive File / Metadata Exposure ({exp['path']})",
                        "category": "Sensitive Data Exposure",
                        "classification": "VERIFIED",
                        "severity": "Critical" if is_env_or_git else "Medium",
                        "cvss_score": 9.1 if is_env_or_git else 5.3,
                        "cwe_id": "CWE-200" if not is_env_or_git else "CWE-538",
                        "cve_ids": [],
                        "port_or_endpoint": f"{target.base_url}{exp['path']}",
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": exp.get("evidence", "")[:280],
                        "verification_basis": "HTTP 200 validated against Soft-404 canary baseline AND matched file format signature (secrets redacted).",
                        "triage_note": "Directly verified non-HTML exposed sensitive artifact.",
                        "remediation_ar": "منع الوصول الخارجي فوراً عبر قواعد خادم الويب، إزالة الملف من الجذر العام، وتدوير أي أسرار مكشوفة.",
                        "remediation_en": "Block public access immediately, remove exposed files from webroot, and rotate any exposed credentials.",
                    }
                )

            for fp in summary.get("soft404_rejected") or []:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"استبعاد إنذار كاذب (Soft-404 Catch-All) على المسار {fp['path']}",
                        "title_en": f"False Positive Filtered via Soft-404 Calibration ({fp['path']})",
                        "category": "Anti-False-Positive Calibration",
                        "classification": "FALSE POSITIVE",
                        "severity": "Info",
                        "cvss_score": 0.0,
                        "cwe_id": "",
                        "cve_ids": [],
                        "port_or_endpoint": f"{target.base_url}{fp['path']}",
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": f"HTTP 200 matched randomized canary response ({fp['body_length']}B, {fp['content_type']})",
                        "verification_basis": "Randomized non-existent path returned identical HTML/200 catch-all page; path is NOT verified exposed.",
                        "triage_note": "Filtered automatically to uphold scientific audit accuracy.",
                        "remediation_ar": "يفضل إعادة كود 404 الفعلي للمسارات غير الموجودة بدلاً من إرجاع 200.",
                        "remediation_en": "Consider returning proper HTTP 404 status codes for nonexistent routes instead of HTTP 200 catch-all.",
                    }
                )

        # 6. Phase 4 Non-Destructive Canary XSS & SQL Error Differential Verification
        if phase == 4 and tname == "python_safe_verifier":
            for xss in summary.get("reflected_canary_findings") or []:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"انعكاس محارف HTML غير مُرمّزة في المعامل '{xss['parameter']}' (Reflected XSS Indicator Verified)",
                        "title_en": f"Unencoded HTML Character Reflection Verified on '{xss['parameter']}'",
                        "category": "Cross-Site Scripting (XSS)",
                        "classification": "VERIFIED",
                        "severity": "High",
                        "cvss_score": 7.1,
                        "cwe_id": "CWE-79",
                        "cve_ids": [],
                        "port_or_endpoint": xss["probe_url"],
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": xss.get("snippet", "")[:260],
                        "verification_basis": "Benign non-executable canary token (with <>\"') reflected verbatim unescaped inside text/html response.",
                        "triage_note": "Confirmed context-escaping failure using non-destructive read-only canary.",
                        "remediation_ar": "تطبيق الترميز السياقي (Contextual Output Encoding) وفرض Content-Security-Policy صارمة.",
                        "remediation_en": "Apply strict context-aware HTML output encoding and enforce Content-Security-Policy.",
                    }
                )

            for sqli in summary.get("sql_diff_findings") or []:
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"تسريب خطأ قاعدة بيانات تفاضلي في المعامل '{sqli['parameter']}' (SQL Error Differential Verified)",
                        "title_en": f"Differential SQL Syntax Error Disclosure Verified on '{sqli['parameter']}'",
                        "category": "SQL Injection Exposure",
                        "classification": "VERIFIED",
                        "severity": "Critical",
                        "cvss_score": 8.6,
                        "cwe_id": "CWE-89",
                        "cve_ids": [],
                        "port_or_endpoint": sqli["probe_url"],
                        "tool_run_id": tid,
                        "tool_name": tname,
                        "raw_evidence_snippet": f"Matched '{sqli['matched_signature']}' (HTTP {sqli['baseline_status']} -> {sqli['probe_status']}): {sqli.get('snippet', '')[:200]}",
                        "verification_basis": "Single-quote differential probe triggered SQL engine syntax error absent from clean baseline response.",
                        "triage_note": "Non-destructive differential confirmation of unparameterized SQL query handling.",
                        "remediation_ar": "استخدام الاستعلامات المُعدّة مسبقاً (Parameterized Queries / Prepared Statements) وإيقاف رسائل الأخطاء التفصيلية.",
                        "remediation_en": "Replace string-interpolated queries with parameterized prepared statements and suppress verbose DB errors.",
                    }
                )

        # 7. Parse external Nuclei JSONL findings if nuclei actually ran
        if tname == "nuclei" and tr["raw_stdout"].strip():
            import json
            for line in tr["raw_stdout"].splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                info = item.get("info") or {}
                sev = str(info.get("severity", "info")).capitalize()
                cve_list = info.get("classification", {}).get("cve-id") or []
                if isinstance(cve_list, str):
                    cve_list = [cve_list]
                findings.append(
                    {
                        "finding_code": next_code(),
                        "phase": phase,
                        "title_ar": f"رصد قالب Nuclei موثّق: {info.get('name', item.get('template-id', 'Unknown'))}",
                        "title_en": str(info.get("name", item.get("template-id", "Nuclei Finding"))),
                        "category": "Nuclei Verified Template",
                        "classification": "VERIFIED",
                        "severity": sev if sev in ("Critical", "High", "Medium", "Low", "Info") else "Medium",
                        "cvss_score": float(info.get("classification", {}).get("cvss-score") or 5.0),
                        "cwe_id": ",".join(info.get("classification", {}).get("cwe-id") or [])[:40],
                        "cve_ids": cve_list,
                        "port_or_endpoint": str(item.get("matched-at", target.base_url)),
                        "tool_run_id": tid,
                        "tool_name": "nuclei",
                        "raw_evidence_snippet": line[:320],
                        "verification_basis": f"Confirmed directly by Nuclei template '{item.get('template-id')}'.",
                        "triage_note": "Direct response-matching verification from Nuclei engine.",
                        "remediation_ar": str(info.get("remediation") or "تطبيق التحديث الأمني أو التصحيح الموصى به في تفاصيل القالب."),
                        "remediation_en": str(info.get("remediation") or "Apply vendor patch or configuration remediation described by template."),
                    }
                )

    return findings, limitations
