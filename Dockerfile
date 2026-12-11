FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.14 /uv /bin/uv

ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON_PREFERENCE=only-system \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project


FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    PYTHONPATH="/app"

WORKDIR /app

# Pin UID/GID 999:999 to match existing VPS ./data bind mounts; keep /app/.venv and /app/app root-owned read-only.
RUN groupadd --system --gid 999 vitabridge \
    && useradd --system --uid 999 --gid 999 --create-home vitabridge \
    && mkdir -p /app/data \
    && chown -R 999:999 /app/data

COPY --from=builder /app/.venv /app/.venv
COPY app ./app

USER vitabridge

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD /app/.venv/bin/python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1

# Run without --access-log so uvicorn never emits query strings (e.g. optional ?token=).
# Reverse proxy (Caddy / Nginx / Cloudflare Tunnel) owns sanitized access logs.
CMD ["uvicorn", "app.main:get_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--proxy-headers", "--forwarded-allow-ips=*"]
