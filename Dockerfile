FROM python:3.13-slim AS runtime

COPY --from=ghcr.io/astral-sh/uv:0.7.12 /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    MCP_TRANSPORT=http \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8000

WORKDIR /app

# Install locked dependencies first for optimal Docker layer caching
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# Copy source code and install the project package
COPY src ./src
COPY scripts ./scripts
RUN uv sync --frozen --no-dev

# Create non-root runtime user and pre-seed demo SQLite DB for immediate cloud demos
RUN useradd --create-home --shell /bin/bash dbguard \
    && mkdir -p /app/data \
    && uv run --no-sync python scripts/seed_demo_db.py --db-path /app/data/demo_saas.db \
    && chown -R dbguard:dbguard /app

USER dbguard

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port=os.environ.get('PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)" || exit 1

CMD ["uv", "run", "--no-sync", "dbguard-mcp"]