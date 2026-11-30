FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Browser probes optional in image; skip hard-fail if download blocked.
RUN playwright install chromium --with-deps || true

COPY . .

RUN mkdir -p /app/data/screenshots /app/data/reports /app/data/har /app/data/wordlists \
    && chmod +x /app/entrypoint.sh

ENV PYTHONPATH=/app
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=8 \
  CMD curl -fsS http://127.0.0.1:8000/api/v1/health || exit 1

CMD ["/app/entrypoint.sh"]
