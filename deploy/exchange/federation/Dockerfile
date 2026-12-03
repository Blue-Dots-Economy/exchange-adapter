# Runs handshake.py, the exchange's operator commands. Local only.
FROM python:3.12-slim
RUN pip install --no-cache-dir "cryptography>=42,<46"
WORKDIR /app
COPY handshake.py bluedots.py test_handshake.py test_bluedots.py ./
ENTRYPOINT ["python3", "handshake.py"]
