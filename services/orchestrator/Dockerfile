FROM python:3.12-slim

WORKDIR /app

RUN pip install uv

COPY packages/var-core /app/packages/var-core
RUN uv pip install --system /app/packages/var-core

COPY services/orchestrator/pyproject.toml .
RUN uv pip install --system -e .

COPY services/orchestrator/src/ /app/src/

ENV PYTHONPATH=/app/src
CMD ["uvicorn", "orchestrator.main:app", "--host", "0.0.0.0", "--port", "8000"]
