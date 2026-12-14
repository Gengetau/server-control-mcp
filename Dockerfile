FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 mcp
WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir . && mkdir -p /data/state /data/workspace && chown -R mcp:mcp /data
USER 10001:10001
ENV SCM_STATE_DIR=/data/state SCM_WORKSPACE=/data/workspace PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["server-control-mcp"]
CMD ["serve"]
