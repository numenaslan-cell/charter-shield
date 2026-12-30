FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 nftables iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY . /opt/charter-shield
COPY docker/trial.py /opt/charter-shield-trial/trial.py
RUN chmod 755 /opt/charter-shield-trial/trial.py
WORKDIR /opt/charter-shield
CMD ["python3", "-u", "-B", "/opt/charter-shield-trial/trial.py"]
