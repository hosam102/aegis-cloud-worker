FROM golang:1.22-bookworm AS go-tools

ENV CGO_ENABLED=0 \
    GOOS=linux \
    GOMAXPROCS=2 \
    GOFLAGS=-p=1

RUN go install -v -ldflags="-s -w" github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v -ldflags="-s -w" github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v -ldflags="-s -w" github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v -ldflags="-s -w" github.com/ffuf/ffuf/v2@latest

FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_DB_PATH=/tmp/aegis_jobs.db \
    ALLOW_LOCAL_LAB=true \
    PORT=8000

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    dnsutils \
    openssl \
    sslscan \
    curl \
    git \
    perl \
    libnet-ssleay-perl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    chmod +x /opt/nikto/program/nikto.pl

COPY --from=go-tools /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=go-tools /go/bin/httpx /usr/local/bin/httpx
COPY --from=go-tools /go/bin/katana /usr/local/bin/katana
COPY --from=go-tools /go/bin/ffuf /usr/local/bin/ffuf

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt wafw00f sqlmap

COPY aegis_backend ./aegis_backend
COPY .env.example ./.env.example

RUN useradd -m -u 10001 aegisuser && \
    chown -R aegisuser:aegisuser /app
USER aegisuser

EXPOSE 8000
CMD ["sh", "-c", "uvicorn aegis_backend.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
