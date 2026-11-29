# cloudily.xyz client agent. Outbound-only: nothing is published or listening.
#   docker run -d --name cloudily-agent --restart unless-stopped --network host --cap-add NET_ADMIN --cap-add NET_RAW \
#     -v cloudily-data:/data -e CLOUDILY_TOKEN=<token from the dashboard> -e CLOUDILY_BACKEND=https://api.example.com cloudily/agent
# (the dashboard shows the exact install command). Also contains aggregator.py, which our own deployment runs on a schedule.
FROM python:3.12-slim

WORKDIR /app

# libpcap for live capture; iptables/nftables for enforcement (only used once enforcement is enabled in the dashboard)
RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 iptables nftables \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cloudboot/ ./cloudboot/
COPY threatshare/ ./threatshare/
COPY models/cloudboot.bin models/cloudboot_meta.json models/replay_sample.npz ./models/
COPY aggregator.py .

ENV CLOUDBOOT_HOME=/data
VOLUME /data
# no EXPOSE: the agent opens no port
CMD ["python", "-m", "cloudboot.agent", "run"]
