from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from .config import Settings


@dataclass(frozen=True)
class ScanProfile:
    id: str
    name_ar: str
    name_en: str
    description_ar: str
    description_en: str
    steps: tuple[str, ...]
    default_ports_count: int
    default_timeout_sec: int
    default_max_duration_sec: int
    default_concurrency: int
    default_crawl_depth: int
    enable_active_ports: bool
    enable_tls: bool
    enable_web_surface: bool
    enable_path_discovery: bool
    enable_safe_poc: bool


PROFILES: dict[str, ScanProfile] = {
    "quick_surface": ScanProfile(
        id="quick_surface",
        name_ar="فحص السطح السريع",
        name_en="Quick Attack Surface",
        description_ar="استطلاع DNS حي، فحص المنافذ الأساسية الأكثر شيوعاً، وتدقيق الترويسات الأمنية وTLS بسرعة.",
        description_en="Live DNS, top common TCP ports, TLS handshake, and HTTP security header baseline.",
        steps=("dns_recon", "port_scan", "tls_audit", "web_surface"),
        default_ports_count=20,
        default_timeout_sec=5,
        default_max_duration_sec=60,
        default_concurrency=5,
        default_crawl_depth=1,
        enable_active_ports=True,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=False,
        enable_safe_poc=False,
    ),
    "standard_audit": ScanProfile(
        id="standard_audit",
        name_ar="التدقيق القياسي المتكامل",
        name_en="Standard Security Audit",
        description_ar="فحص شامل متوازن يجمع بين الاستطلاع، المنافذ، TLS، كشف المسارات الحساسة، والتحقق القرائي الآمن.",
        description_en="Balanced full audit covering DNS, ports, TLS, path/secret exposure, and safe non-destructive checks.",
        steps=("dns_recon", "port_scan", "tls_audit", "web_surface", "path_audit", "safe_poc"),
        default_ports_count=50,
        default_timeout_sec=8,
        default_max_duration_sec=180,
        default_concurrency=6,
        default_crawl_depth=2,
        enable_active_ports=True,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=True,
        enable_safe_poc=True,
    ),
    "deep_infra_web": ScanProfile(
        id="deep_infra_web",
        name_ar="التدقيق العميق للبنية والويب",
        name_en="Deep Infrastructure & Web",
        description_ar="تغطية موسعة للمنافذ، الزحف العميق لنقاط النهاية، المسارات المتروكة، والتحقق غير التخريبي.",
        description_en="Extended port range, deeper crawling, leftover file checks, and full safe verification.",
        steps=("dns_recon", "port_scan", "tls_audit", "web_surface", "path_audit", "safe_poc"),
        default_ports_count=150,
        default_timeout_sec=12,
        default_max_duration_sec=360,
        default_concurrency=8,
        default_crawl_depth=3,
        enable_active_ports=True,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=True,
        enable_safe_poc=True,
    ),
    "web_owasp_top10": ScanProfile(
        id="web_owasp_top10",
        name_ar="تدقيق تطبيقات الويب OWASP",
        name_en="Web Application & OWASP Baseline",
        description_ar="يركز على ترويسات الويب، الكوكيز، كشف المسارات والملفات الحساسة، وفحوصات XSS/SQLi الآمنة.",
        description_en="Focused on web headers, cookie flags, exposed files, and safe canary XSS / differential SQL checks.",
        steps=("dns_recon", "tls_audit", "web_surface", "path_audit", "safe_poc"),
        default_ports_count=10,
        default_timeout_sec=8,
        default_max_duration_sec=180,
        default_concurrency=6,
        default_crawl_depth=2,
        enable_active_ports=False,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=True,
        enable_safe_poc=True,
    ),
    "passive_recon_osint": ScanProfile(
        id="passive_recon_osint",
        name_ar="الاستطلاع السلبي فقط (DNS/SPF/DMARC)",
        name_en="Passive Recon & DNS Audit",
        description_ar="استعلامات DNS حية وتحليل سجلات البريد SPF/DMARC دون إرسال فحوصات نشطة على المنافذ أو المسارات.",
        description_en="Strictly passive DNS, A/AAAA/MX/NS/TXT/SPF/DMARC intelligence with zero active port probing.",
        steps=("dns_recon",),
        default_ports_count=0,
        default_timeout_sec=6,
        default_max_duration_sec=45,
        default_concurrency=2,
        default_crawl_depth=0,
        enable_active_ports=False,
        enable_tls=False,
        enable_web_surface=False,
        enable_path_discovery=False,
        enable_safe_poc=False,
    ),
    "tls_crypto_hardening": ScanProfile(
        id="tls_crypto_hardening",
        name_ar="تدقيق التشفير والشهادات (TLS/SSL)",
        name_en="TLS/SSL & Crypto Hardening",
        description_ar="فحص الشهادة الرقمية، الصلاحية، خوارزميات التشفير، بروتوكولات TLS، وترويسة HSTS.",
        description_en="Deep TLS handshake analysis via OpenSSL/SSLScan, certificate chain verification, and HSTS checks.",
        steps=("dns_recon", "tls_audit", "web_surface"),
        default_ports_count=5,
        default_timeout_sec=10,
        default_max_duration_sec=90,
        default_concurrency=3,
        default_crawl_depth=1,
        enable_active_ports=False,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=False,
        enable_safe_poc=False,
    ),
    "api_endpoint_audit": ScanProfile(
        id="api_endpoint_audit",
        name_ar="فحص واجهات البرمجة (API & Docs)",
        name_en="API & Endpoint Exposure",
        description_ar="اكتشاف نقاط API والتوثيق المكشوف (Swagger/OpenAPI)، CORS، وترويسات الحماية.",
        description_en="Inspects API endpoints, Swagger/OpenAPI exposure, CORS headers, and safe input handling.",
        steps=("dns_recon", "tls_audit", "web_surface", "path_audit", "safe_poc"),
        default_ports_count=15,
        default_timeout_sec=8,
        default_max_duration_sec=150,
        default_concurrency=5,
        default_crawl_depth=2,
        enable_active_ports=False,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=True,
        enable_safe_poc=True,
    ),
    "safe_poc_verification": ScanProfile(
        id="safe_poc_verification",
        name_ar="التحقق القرائي الآمن للثغرات",
        name_en="Safe Non-Destructive PoC Verification",
        description_ar="تشغيل فحوصات التحقق القرائية غير التخريبية فقط لتأكيد أو دحض الثغرات المحتملة بأدلة حية.",
        description_en="Runs Nuclei templates (if installed) plus safe read-only canary XSS & SQL differential probes.",
        steps=("web_surface", "path_audit", "safe_poc"),
        default_ports_count=10,
        default_timeout_sec=10,
        default_max_duration_sec=180,
        default_concurrency=4,
        default_crawl_depth=2,
        enable_active_ports=False,
        enable_tls=False,
        enable_web_surface=True,
        enable_path_discovery=True,
        enable_safe_poc=True,
    ),
    "compliance_headers_baseline": ScanProfile(
        id="compliance_headers_baseline",
        name_ar="تدقيق ترويسات الامتثال والسياسات",
        name_en="Compliance & Security Headers Baseline",
        description_ar="تقييم ترويسات المتصفح الأمنية، الكوكيز، ملفات security.txt/robots.txt، وبروتوكول HTTPS.",
        description_en="Evaluates HSTS, CSP, X-Frame-Options, cookie security attributes, TLS, and SPF/DMARC.",
        steps=("dns_recon", "tls_audit", "web_surface"),
        default_ports_count=5,
        default_timeout_sec=6,
        default_max_duration_sec=75,
        default_concurrency=4,
        default_crawl_depth=1,
        enable_active_ports=False,
        enable_tls=True,
        enable_web_surface=True,
        enable_path_discovery=False,
        enable_safe_poc=False,
    ),
}


def resolve_resource_limits(
    profile_id: str,
    overrides: dict[str, Any] | None,
    settings: Settings,
) -> tuple[ScanProfile, dict[str, int]]:
    profile = PROFILES.get(profile_id)
    if not profile:
        raise ValueError(f"Unknown scan profile '{profile_id}'. Available: {', '.join(PROFILES.keys())}")

    ov = overrides or {}

    def clamp_int(key: str, default: int, lo: int, hi: int) -> int:
        raw = ov.get(key, default)
        try:
            val = int(raw)
        except (TypeError, ValueError):
            val = default
        return max(lo, min(hi, val))

    limits = {
        "max_ports": clamp_int("max_ports", profile.default_ports_count, 0, settings.hard_max_ports),
        "request_timeout_sec": clamp_int("request_timeout_sec", profile.default_timeout_sec, 2, 30),
        "max_duration_sec": clamp_int("max_duration_sec", profile.default_max_duration_sec, 15, settings.hard_max_duration_sec),
        "concurrency": clamp_int("concurrency", profile.default_concurrency, 1, settings.hard_max_concurrency),
        "crawl_depth": clamp_int("crawl_depth", profile.default_crawl_depth, 0, settings.hard_max_depth),
    }
    return profile, limits


def list_profiles_payload() -> list[dict[str, Any]]:
    return [asdict(p) for p in PROFILES.values()]
