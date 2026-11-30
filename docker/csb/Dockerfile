# Image used by both the `csb` (bridge) and `mcp-sim` / `fake-access` e2e services. Build context = repo root.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client util-linux procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --shell /bin/sh csb \
 && mkdir -p /data /shared && chown csb: /data && chmod 1777 /shared
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY docker /app/docker
ENV XDG_CONFIG_HOME=/data/config XDG_STATE_HOME=/data/state XDG_RUNTIME_DIR=/data/run PYTHONUNBUFFERED=1
