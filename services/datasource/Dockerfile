# Legitimate CSV source for the import feature. Allowlisted in the secure app.
FROM python:3.13-slim
WORKDIR /srv
COPY sample.csv .
USER nobody
EXPOSE 8080
CMD ["python", "-m", "http.server", "8080", "--bind", "0.0.0.0"]
