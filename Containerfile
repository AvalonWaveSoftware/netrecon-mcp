FROM registry.fedoraproject.org/fedora:44@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba

LABEL org.opencontainers.image.title="netrecon-mcp" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.description="Hardened read-only network reconnaissance MCP server" \
      org.opencontainers.image.base.name="registry.fedoraproject.org/fedora:44" \
      org.opencontainers.image.base.digest="sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"

RUN dnf install -y \
        --setopt=install_weak_deps=False \
        --setopt=gpgcheck=1 \
        iputils \
        nmap \
        bind-utils \
        whois \
        python3 \
        python3-mcp \
    && dnf clean all \
    && rm -rf /var/cache/dnf /var/lib/dnf/history* \
    && groupadd --gid 10001 --system netrecon \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin netrecon \
    && mkdir -p /app/src

COPY --chown=0:0 src/netrecon_mcp /app/src/netrecon_mcp

RUN find /app -type d -exec chmod 0555 {} + \
    && find /app -type f -exec chmod 0444 {} +

ENV PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_TRANSPORT=streamable-http \
    MCP_BIND_HOST=0.0.0.0 \
    MCP_BIND_PORT=8080

EXPOSE 8080

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/usr/bin/python3", "-m", "netrecon_mcp"]
