FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nodejs \
    npm \
    nmap \
    nuclei \
    ffuf \
    gobuster \
    sqlmap \
    nikto \
    whatweb \
    sslscan \
    whois \
    bind9-dnsutils \
    john \
    hashcat \
    tshark \
    jq \
    netcat-openbsd \
    python3 \
    curl \
    git \
    openssl \
    ca-certificates \
    && apt-get clean \
    && rm -rf /var/cache/apt/archives/*.deb /var/lib/apt/lists/*

# Optional full exploitation framework (larger image layer):
# RUN apt-get update && apt-get install -y --no-install-recommends metasploit-framework && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash awmruntime && mkdir -p /workspace && chown -R awmruntime:awmruntime /workspace
USER awmruntime
WORKDIR /app

COPY agent-server.mjs /app/agent-server.mjs

EXPOSE 7443
VOLUME ["/workspace"]

ENV AWM_KALI_PORT=7443
ENV AWM_WORKSPACE_ROOT=/workspace

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:7443/healthz >/dev/null || exit 1

CMD ["node", "/app/agent-server.mjs"]
