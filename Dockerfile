FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_CACHE=1

WORKDIR /app

# Create unprivileged runtime user and persistent data mount point.
RUN groupadd --system vitabridge && useradd --system --gid vitabridge --create-home vitabridge \
    && mkdir -p /app/data && chown -R vitabridge:vitabridge /app

COPY pyproject.toml ./
COPY app ./app

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

USER vitabridge

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1

# Run without --access-log so uvicorn never emits query strings (e.g. optional ?token=).
# Reverse proxy (nginx.conf.example) owns sanitized access logs.
CMD ["uvicorn", "app.main:get_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--proxy-headers", "--forwarded-allow-ips=*"]
