# Runs handshake.py, the exchange's operator commands. Built locally by
# docker-compose.yml, and published as <owner>/exchange-toolbox by ci-release.yml
# for the exchange front door in bluedots-automation.
FROM python:3.12-slim
RUN pip install --no-cache-dir "cryptography>=42,<46"
WORKDIR /app
COPY handshake.py exchange_commands.py test_handshake.py test_exchange_commands.py ./
ENTRYPOINT ["python3", "handshake.py"]
