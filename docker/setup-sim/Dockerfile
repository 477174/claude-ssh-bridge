# `csb setup` e2e container: the csb image + stand-ins for what docker lacks (systemd, loginctl, cloudflared). Build context = repo root.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client util-linux procps passwd \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
 && rm -f /usr/local/lib/python3.12/site-packages/claude_ssh_bridge-*.dist-info/direct_url.json \
 && mkdir -p /opt/csb/bin && printf '#!/bin/sh\nexec /usr/local/bin/csb "$@"\n' > /opt/csb/bin/csb && chmod -R a+rX,go-w /opt/csb && chmod 0755 /opt/csb/bin/csb
COPY docker /app/docker
RUN cp /app/docker/setup-sim/shims/* /usr/local/bin/ && chmod 0755 /usr/local/bin/systemctl /usr/local/bin/loginctl /usr/local/bin/cloudflared
ENV PYTHONUNBUFFERED=1
