FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS builder

WORKDIR /app
COPY pyproject.toml README.md ./
COPY app ./app
RUN uv venv /app/.venv && uv pip install --python /app/.venv/bin/python . --no-cache

FROM python:3.12-slim-bookworm

RUN groupadd -r nsgo && useradd -r -g nsgo nsgo
WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
COPY app ./app
COPY pyproject.toml .

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

USER nsgo
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--loop", "asyncio"]
