FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# SWA-CONF-02 fix: serve over HTTPS so the Secure cookie flag and HSTS apply.
# The certificate is self-signed and generated at build time for local use only;
# a real deployment terminates TLS with a certificate from a trusted CA.
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /certs \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
       -addext "subjectAltName=DNS:localhost,DNS:secure,IP:127.0.0.1" \
       -keyout /certs/key.pem -out /certs/cert.pem
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY . .
# SWA-CONF-01 fix: production WSGI server (gunicorn), no debugger, non-root user.
RUN useradd --system --uid 10001 appuser && mkdir -p /app/instance && chown appuser /app/instance \
    && chown appuser /certs/key.pem
USER appuser
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", \
     "--certfile", "/certs/cert.pem", "--keyfile", "/certs/key.pem", "app:app"]
