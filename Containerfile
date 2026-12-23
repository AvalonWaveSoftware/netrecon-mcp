FROM registry.fedoraproject.org/fedora:44@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba

ARG VCS_REF=unknown
ARG BUILD_DATE=1970-01-01T00:00:00Z

LABEL org.opencontainers.image.title="netrecon-mcp" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.description="Hardened read-only network reconnaissance MCP server. netrecon-mcp and its container image cannot be shipped as a product or commercial product as is; internal use only unless you purchase an Nmap OEM license (https://nmap.org/oem/); BSD-3-Clause covers only netrecon-mcp's own code." \
      com.avalonwavesoftware.notice.distribution="netrecon-mcp and its container image cannot be shipped as a product or commercial product as is; internal use only unless you purchase an Nmap OEM license (https://nmap.org/oem/); BSD-3-Clause covers only netrecon-mcp's own code." \
      org.opencontainers.image.url="https://github.com/AvalonWaveSoftware/netrecon-mcp" \
      org.opencontainers.image.vendor="AvalonWave Software" \
      org.opencontainers.image.source="https://github.com/AvalonWaveSoftware/netrecon-mcp" \
      org.opencontainers.image.documentation="https://github.com/AvalonWaveSoftware/netrecon-mcp#readme" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT AND GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later AND LGPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later AND LGPL-3.0-or-later AND BSD-2-Clause AND BSD-3-Clause AND BSD-4-Clause AND BSD-4-Clause-UC AND 0BSD AND ISC AND MPL-2.0 AND Apache-2.0 AND BSL-1.0 AND Python-2.0.1 AND PSF-2.0 AND Zlib AND CC0-1.0 AND CC-BY-4.0 AND OLDAP-2.8 AND Unicode-3.0 AND Unicode-DFS-2016 AND MIT-open-group AND blessing AND Vim AND LicenseRef-Nmap AND LicenseRef-Fedora-Public-Domain" \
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
    && find / -xdev \( -perm -4000 -o -perm -2000 \) -exec chmod a-s {} + \
    && printf '%s\n' \
        'import errno, os, stat' \
        'root_dev = os.lstat("/").st_dev' \
        'ignored = {errno.ENODATA, errno.ENOENT, errno.ENOTSUP, errno.EOPNOTSUPP}' \
        'for dirpath, dirnames, filenames in os.walk("/", topdown=True, followlinks=False):' \
        '    kept = []' \
        '    for d in dirnames:' \
        '        p = os.path.join(dirpath, d)' \
        '        try:' \
        '            st = os.lstat(p)' \
        '        except FileNotFoundError:' \
        '            continue' \
        '        if stat.S_ISDIR(st.st_mode) and st.st_dev == root_dev:' \
        '            kept.append(d)' \
        '    dirnames[:] = kept' \
        '    for f in filenames:' \
        '        full = os.path.join(dirpath, f)' \
        '        try:' \
        '            st = os.lstat(full)' \
        '        except FileNotFoundError:' \
        '            continue' \
        '        if not stat.S_ISREG(st.st_mode) or st.st_dev != root_dev:' \
        '            continue' \
        '        try:' \
        '            os.removexattr(full, "security.capability")' \
        '        except OSError as exc:' \
        '            if exc.errno not in ignored:' \
        '                raise' \
        | python3 - \
    && rm -rf /usr/share/nmap/scripts \
    && groupadd --gid 10001 --system netrecon \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin netrecon \
    && mkdir -p /etc/netrecon && chmod 0555 /etc/netrecon \
    && mkdir -p /app/src /app/licenses \
    && test -s /usr/share/licenses/nmap/LICENSE \
    && test -s /usr/share/licenses/nmap-ncat/LICENSE \
    && install -o 0 -g 0 -m 0444 /usr/share/licenses/nmap/LICENSE /app/licenses/NMAP-LICENSE.txt \
    && rpm -qa --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SOURCERPM}\t%{LICENSE}\n' | LC_ALL=C sort > /app/rpm-manifest.txt \
    && test -s /app/rpm-manifest.txt \
    && rpm -qa -L | grep -v '^(contains no files)$' | LC_ALL=C sort -u > /app/licenses/rpm-license-files.txt \
    && test -s /app/licenses/rpm-license-files.txt

COPY --chown=0:0 src/netrecon_mcp /app/src/netrecon_mcp
COPY --chown=0:0 --chmod=0444 LICENSE /app/LICENSE
COPY --chown=0:0 --chmod=0444 NOTICE /app/licenses/NOTICE
COPY --chown=0:0 --chmod=0444 SOURCE-POINTERS.txt /app/licenses/SOURCE-POINTERS.txt
COPY --chown=0:0 --chmod=0444 THIRD-PARTY-LICENSES /app/licenses/THIRD-PARTY-LICENSES

RUN chown -R 0:0 /app \
    && find /app -type d -exec chmod 0555 {} + \
    && find /app -type f -exec chmod 0444 {} +

ENV PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_TRANSPORT=streamable-http \
    MCP_BIND_HOST=127.0.0.1 \
    MCP_BIND_PORT=8080

EXPOSE 8080

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/usr/bin/python3", "-m", "netrecon_mcp"]
