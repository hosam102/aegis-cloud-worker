# AEGIS-AI Cloud Scanner Worker (`aegis-cloud-worker`)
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
