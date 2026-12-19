# SOVEREIGN platform image: the gateway, Policy Engine, Governor, scheduler and audit log.
# Worlds are NOT run inside this container; it asks the host's Docker engine for them (see docker-compose.yml).
# Build: docker build -t sovereign:latest .
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates docker.io \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY sovereign ./sovereign
COPY specs ./specs
RUN pip install --no-cache-dir ".[llm]"
ENV SOVEREIGN_DATA=/data SOVEREIGN_SPEC_ROOT=/app/specs SOVEREIGN_BACKEND=docker PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8700 8701 8702
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8700/healthz',timeout=4)"
# Agent ports listen on all interfaces inside the container; docker-compose publishes only what Caddy needs.
CMD ["sovereign", "serve", "--host", "0.0.0.0", "--admin-host", "0.0.0.0"]
