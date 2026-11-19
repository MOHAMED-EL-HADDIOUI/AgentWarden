FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY packages/warden-core /tmp/warden-core
COPY packages/warden-gateway /tmp/warden-gateway
RUN pip install --no-cache-dir -e /tmp/warden-core -e /tmp/warden-gateway
RUN useradd --system --uid 10002 --create-home warden
USER warden
EXPOSE 8787
CMD ["warden-gateway", "run", "--config", "/etc/warden/gateway.yaml"]
