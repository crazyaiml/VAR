FROM python:3.12-slim
WORKDIR /app
RUN pip install uv
COPY packages/var-core /app/packages/var-core
RUN uv pip install --system /app/packages/var-core
COPY services/dep-graph/pyproject.toml .
RUN uv pip install --system -e .
COPY services/dep-graph/src/ /app/src/
ENV PYTHONPATH=/app/src
CMD ["python", "-m", "dep_graph.worker"]
