FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY packages/warden-core /tmp/warden-core
COPY packages/warden-api /tmp/warden-api
# Threat-intel dataset served by GET /intel/feed (FR-42).
COPY intel /app/intel
RUN pip install --no-cache-dir -e /tmp/warden-core -e /tmp/warden-api
RUN useradd --system --uid 10001 --create-home warden
USER warden
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=2)" || exit 1
CMD ["uvicorn", "warden_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
