FROM python:3.12-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install uv
COPY packages/var-core /app/packages/var-core
RUN uv pip install --system /app/packages/var-core
COPY services/fix-agent/pyproject.toml .
RUN uv pip install --system -e .
COPY services/fix-agent/src/ /app/src/
ENV PYTHONPATH=/app/src
CMD ["python", "-m", "fix_agent.worker"]
