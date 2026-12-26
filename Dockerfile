FROM python:3.12-slim

LABEL org.opencontainers.image.title="RemMap"       org.opencontainers.image.description="Unified AI, MCP, Agentic & Snowflake Security CLI"       org.opencontainers.image.url="https://remmap.com"       org.opencontainers.image.source="https://github.com/remmapai/remmap"       org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir --no-deps .     && useradd --create-home --uid 10001 remmap

USER remmap
WORKDIR /workspace

ENTRYPOINT ["remmap"]
CMD ["--help"]
