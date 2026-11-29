# The demo node: the real, signed agent binary (mounted at run time) plus the tools it needs to change a firewall.
FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables iptables ca-certificates python3 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/cloudily-agent"]
CMD ["run"]
