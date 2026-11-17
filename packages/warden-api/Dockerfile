FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi uvicorn[standard] httpx sqlalchemy alembic psycopg-binary python-jose passlib
COPY packages/warden-core /tmp/warden-core
COPY packages/warden-api /tmp/warden-api
RUN pip install --no-cache-dir -e /tmp/warden-core -e /tmp/warden-api
EXPOSE 8000
CMD ["warden-api", "--host", "0.0.0.0", "--port", "8000"]
