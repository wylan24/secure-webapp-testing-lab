FROM python:3.13-slim
WORKDIR /srv
COPY server.py .
USER nobody
EXPOSE 9000
CMD ["python", "server.py"]
