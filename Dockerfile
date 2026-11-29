# Hosted Audrex MCP connector (remote mode). Serves streamable HTTP on :8000 at /mcp.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AUDREX_MCP_HOST=0.0.0.0 \
    AUDREX_MCP_PORT=8000

WORKDIR /app
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install ".[mcp]" "mcp>=1.2,<2" \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin audrex \
 && mkdir -p /data && chown 10001 /data

USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8000), 3)"
CMD ["audrex-scanner-mcp", "--http"]
