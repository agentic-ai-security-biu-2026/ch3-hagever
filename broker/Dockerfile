FROM docker.io/library/python:3.12-slim
WORKDIR /app
COPY broker/broker.py broker/vault.py ./
EXPOSE 8080
CMD ["python", "broker.py"]
