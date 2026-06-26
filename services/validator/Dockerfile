FROM python:3.12-slim
WORKDIR /app

# git for cloning; curl+ca-certificates for Trivy installer
RUN apt-get update && apt-get install -y --no-install-recommends \
      git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy — pin to latest stable at build time
RUN TRIVY_VERSION=$(curl -sSf https://api.github.com/repos/aquasecurity/trivy/releases/latest \
      | grep '"tag_name"' | head -1 | cut -d'"' -f4 | tr -d 'v') && \
    curl -sSfL \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      | tar -xz -C /usr/local/bin trivy && \
    trivy --version

RUN pip install uv
COPY packages/var-core /app/packages/var-core
RUN uv pip install --system /app/packages/var-core
COPY services/validator/pyproject.toml .
RUN uv pip install --system -e .
COPY services/validator/src/ /app/src/
ENV PYTHONPATH=/app/src
CMD ["python", "-m", "validator.worker"]
