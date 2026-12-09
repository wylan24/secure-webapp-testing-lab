# Python-based tools used by scripts/run-all.sh, pinned for reproducible evidence.
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install --no-cache-dir \
      "bandit[sarif]==1.9.4" \
      "pip-audit==2.10.1" \
      "pytest==9.2.0" \
      "requests==2.34.2" \
      "packaging==25.0" \
      "Flask==3.1.3"
WORKDIR /src
