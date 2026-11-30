#!/bin/sh
set -eu

echo "WEBAUDIT backend starting…"

# Wait for Postgres before uvicorn (Coolify volume / first boot races).
python - <<'PY'
import os, sys, time
url = os.environ.get("DATABASE_URL", "")
if "postgresql" not in url and "postgres" not in url:
    sys.exit(0)
host = "db"
try:
    # postgresql+asyncpg://user:pass@db:5432/db
    after = url.split("@", 1)[1]
    host = after.split("/", 1)[0].split(":")[0]
except Exception:
    pass
import socket
for i in range(60):
    try:
        with socket.create_connection((host, 5432), timeout=2):
            print(f"postgres ready at {host}:5432")
            break
    except OSError as e:
        print(f"waiting for postgres {host}:5432 ({i+1}/60): {e}")
        time.sleep(2)
else:
    print("WARNING: postgres still unreachable — starting anyway", file=sys.stderr)
PY

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
