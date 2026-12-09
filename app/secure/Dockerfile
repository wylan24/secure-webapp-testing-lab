FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# SWA-CONF-01 fix: production WSGI server (gunicorn), no debugger, non-root user.
RUN useradd --system --uid 10001 appuser && mkdir -p /app/instance && chown appuser /app/instance
USER appuser
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "app:app"]
