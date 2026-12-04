from __future__ import annotations

import io
import zipfile
from pathlib import Path


DOCKERFILE_CONTENT = """# Stage 1: Go Security Tools Builder (nuclei, httpx, katana, ffuf)
FROM golang:1.22-bookworm AS go-tools
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \\
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \\
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \\
    go install -v github.com/ffuf/ffuf/v2@latest

# Stage 2: Production Python FastAPI + Security Worker Image
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1 \\
    PIP_NO_CACHE_DIR=1 \\
    HOME=/tmp \\
    AEGIS_DB_PATH=/tmp/aegis_jobs.db

RUN apt-get update && apt-get install -y --no-install-recommends \\
    nmap \\
    dnsutils \\
    openssl \\
    sslscan \\
    curl \\
    ca-certificates \\
    nikto \\
    whatweb \\
    wafw00f \\
    sqlmap \\
    && rm -rf /var/lib/apt/lists/*

COPY --from=go-tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go-tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=go-tools /go/bin/katana /usr/local/bin/katana
COPY --from=go-tools /go/bin/ffuf /usr/local/bin/ffuf

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY aegis_backend ./aegis_backend
COPY .env.example ./.env.example

RUN useradd -m -u 10001 aegisuser && \\
    mkdir -p /app/data && \\
    chown -R aegisuser:aegisuser /app

USER aegisuser

ENV AEGIS_BACKEND_HOST=0.0.0.0 \\
    PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \\
  CMD curl -fsS http://127.0.0.1:${PORT}/health || exit 1

CMD ["sh", "-c", "uvicorn aegis_backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
"""

REQUIREMENTS_CONTENT = """fastapi>=0.115.0
uvicorn[standard]>=0.30.0
pydantic>=2.7.0
httpx>=0.27.0
dnspython>=2.6.0
pytest>=8.2.0
"""

RENDER_YAML_CONTENT = """services:
  - type: web
    name: aegis-ai-cloud-worker
    runtime: docker
    plan: free
    healthCheckPath: /health
    envVars:
      - key: AEGIS_API_KEY
        sync: false
      - key: ALLOW_LOCAL_LAB
        value: "false"
      - key: GEMINI_MODEL
        value: "gemini-2.5-flash"
      - key: AEGIS_DB_PATH
        value: "/tmp/aegis_jobs.db"
      - key: AEGIS_HARD_MAX_DURATION_SEC
        value: "300"
"""

ENV_EXAMPLE_CONTENT = """# Backend X-API-Key authentication token (generate with: python3 -c "import secrets; print(secrets.token_urlsafe(32))")
AEGIS_API_KEY=

# Explicit opt-in for scanning controlled local labs (127.0.0.1 / localhost / RFC1918). Keep false in public production!
ALLOW_LOCAL_LAB=false

# SQLite persistent job queue path
AEGIS_DB_PATH=./aegis_jobs.db

# Worker & Resource Safety Bounds
AEGIS_MAX_CONCURRENT_JOBS=2
AEGIS_HARD_MAX_DURATION_SEC=600
AEGIS_HARD_MAX_PORTS=1000
AEGIS_HARD_MAX_DEPTH=3
AEGIS_HARD_MAX_CONCURRENCY=10

# Configurable Gemini Model ID
GEMINI_MODEL=gemini-2.5-flash
"""

GITIGNORE_CONTENT = """__pycache__/
*.py[cod]
*.db
*.db-wal
*.db-shm
.env
.pytest_cache/
data/
"""

README_CONTENT = """# AEGIS-AI Cloud Scanner Worker (`aegis-cloud-worker`)
**Developed & Engineered by Eng. Hosam Marzah | تطوير وهندسة: المهندس حسام مرزح**

## English Guide — Architecture & Deployment

### Overview
This package runs the **AEGIS-AI FastAPI API & Persistent SQLite Worker Tier** with real security scanners (`nmap`, `nuclei`, `nikto`, `whatweb`, `wafw00f`, `dig`, `openssl`, `sslscan`, `httpx`, `katana`, `ffuf`, `sqlmap`) executing via `subprocess(..., shell=False)` and strict scientific classification (`VERIFIED`, `OBSERVED`, `POTENTIAL`, `INCONCLUSIVE`, `FALSE POSITIVE`).

### Quick Local Docker Run
```bash
cp .env.example .env
# Set a strong AEGIS_API_KEY in .env
docker build -t aegis-cloud-worker .
docker run -p 8000:8000 --env-file .env aegis-cloud-worker
```

### Run Automated Tests (`pytest`)
```bash
pip install -r requirements.txt
pytest -v aegis_backend/tests/test_engine.py
```

### Render Deployment & Free Tier Caveats
1. Connect your repository containing this bundle to Render (`render.yaml` binds automatically to `$PORT` and checks `/health`).
2. **Important Render Free Tier Caveats:**
   - **Sleep / Spin-Down:** Free web services spin down after 15 minutes of inactivity; cold-starts take ~30–50 seconds.
   - **Ephemeral Filesystem:** Render Free instances do not provide persistent disks; `/tmp/aegis_jobs.db` resets across redeploys or restarts unless you upgrade to a Persistent Disk or managed SQL database.
   - **Memory & Timeout Limits:** Free instances have limited RAM (512MB); prefer `quick_surface` or `standard_audit` profiles and cap `max_duration_sec` cleanly.

---

## الدليل العربي — البنية والتشغيل السحابي

### نبذة
تضم هذه الحزمة خادم **FastAPI** وطابور المهام الدائم **SQLite (`aegis_jobs.db`)** ومشغّل الأدوات الأمنية الحقيقية (`nmap`, `nuclei`, `openssl`, `sslscan`, `nikto`, `katana`, `ffuf`, `sqlmap`) مع حماية `X-API-Key` وحاجز `SSRF` ومحرك التصنيف العلمي الخماسي للأدلة.

### التشغيل السريع محلياً (Python أو Docker)
```bash
python3 -m pip install -r requirements.txt
export AEGIS_API_KEY="your-strong-secret-key"
uvicorn aegis_backend.main:app --host 0.0.0.0 --port 8000
```

### تنبيهات مهمة عند النشر على خطة Render المجانية (Render Free)
1. **الخمول وإعادة التشغيل:** تتوقف الخدمة مؤقتاً بعد 15 دقيقة من عدم الاستخدام وتستغرق بضع ثوانٍ عند أول طلب.
2. **القرص المؤقت (Ephemeral Disk):** قاعدة `SQLite` في الخطة المجانية يُعاد ضبطها عند إعادة النشر ما لم يُربط قرص دائم.
3. **حدود الذاكرة:** يُنصح باستخدام ملفي `quick_surface` أو `standard_audit` وتقليل التوازي على الخطة المجانية لتجنب نفاد الذاكرة.
"""


def build_cloud_worker_zip() -> bytes:
    backend_dir = Path(__file__).resolve().parent
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Dockerfile", DOCKERFILE_CONTENT)
        zf.writestr("requirements.txt", REQUIREMENTS_CONTENT)
        zf.writestr("render.yaml", RENDER_YAML_CONTENT)
        zf.writestr(".env.example", ENV_EXAMPLE_CONTENT)
        zf.writestr(".gitignore", GITIGNORE_CONTENT)
        zf.writestr("README.md", README_CONTENT)

        for py_file in sorted(backend_dir.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = py_file.relative_to(backend_dir.parent).as_posix()
            zf.write(py_file, arcname=rel)

    return buf.getvalue()
