FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir httpx aiohttp pyyaml click
COPY packages/warden-core /tmp/warden-core
COPY packages/warden-gateway /tmp/warden-gateway
RUN pip install --no-cache-dir -e /tmp/warden-core -e /tmp/warden-gateway
EXPOSE 8787
CMD ["warden-gateway", "run", "--config", "/etc/warden/gateway.yaml"]
