FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system app && useradd --system --gid app app
WORKDIR /app

COPY pyproject.toml README.md ./
COPY dataops_agent/ ./dataops_agent/
COPY sample_env/ ./sample_env/

RUN mkdir -p /app/artifacts && chown -R app:app /app
USER app

ENTRYPOINT ["python", "-m", "dataops_agent.cli"]
CMD ["triage", "--incident", "INC-101", "--audit-log", "/app/artifacts/audit.jsonl"]
