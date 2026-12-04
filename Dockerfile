# Stage 1: Go Security Tools Builder (nuclei, httpx, katana, ffuf)
FROM golang:1.24-bookworm AS go-tools
ENV GOTOOLCHAIN=auto
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/ffuf/ffuf/v2@latest

# Stage 2: Production Python FastAPI + Security Worker Image
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    AEGIS_DB_PATH=/tmp/aegis_jobs.db

RUN apt-get update && apt-get install -y --no-install-recommends nmap dnsutils openssl sslscan curl git perl libnet-ssleay-perl ca-certificates && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    chmod +x /opt/nikto/program/nikto.pl

COPY --from=go-tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go-tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=go-tools /go/bin/katana /usr/local/bin/katana
COPY --from=go-tools /go/bin/ffuf /usr/local/bin/ffuf

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt sqlmap wafw00f

COPY aegis_backend ./aegis_backend
COPY .env.example ./.env.example

RUN useradd -m -u 10001 aegisuser && \
    mkdir -p /app/data && \
    chown -R aegisuser:aegisuser /app

USER aegisuser

ENV AEGIS_BACKEND_HOST=0.0.0.0 \
    PORT=8000

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:${PORT}/health || exit 1

CMD ["sh", "-c", "uvicorn aegis_backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
