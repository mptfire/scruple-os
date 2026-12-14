FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SCRUPLE_OS_LOG_DIR=/data/logs \
    SCRUPLE_OS_BIND=0.0.0.0 \
    SCRUPLE_OS_PORT=8787

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config libsecp256k1-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY scruple_os/ ./scruple_os/

RUN pip install --no-cache-dir ".[server]" \
    && useradd -u 1000 -m -s /usr/sbin/nologin scruple \
    && mkdir -p /data/logs \
    && chown -R scruple:scruple /app /data

USER scruple
VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8787/api/v1/auth/status', timeout=3); assert r.status==200"

ENTRYPOINT ["scruple-os"]
CMD ["serve"]
