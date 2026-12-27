FROM registry.fedoraproject.org/fedora:44@sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba

ARG VCS_REF=unknown
ARG BUILD_DATE=1970-01-01T00:00:00Z

LABEL org.opencontainers.image.title="netrecon-mcp" \
      org.opencontainers.image.version="0.2.0" \
      org.opencontainers.image.description="Hardened read-only network reconnaissance MCP server. netrecon-mcp and its container image cannot be shipped as a product or commercial product as is; internal use only unless you purchase an Nmap OEM license (https://nmap.org/oem/); BSD-3-Clause covers only netrecon-mcp's own code." \
      com.avalonwavesoftware.notice.distribution="netrecon-mcp and its container image cannot be shipped as a product or commercial product as is; internal use only unless you purchase an Nmap OEM license (https://nmap.org/oem/); BSD-3-Clause covers only netrecon-mcp's own code." \
      org.opencontainers.image.url="https://github.com/AvalonWaveSoftware/netrecon-mcp" \
      org.opencontainers.image.vendor="AvalonWave Software" \
      org.opencontainers.image.source="https://github.com/AvalonWaveSoftware/netrecon-mcp" \
      org.opencontainers.image.documentation="https://github.com/AvalonWaveSoftware/netrecon-mcp#readme" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="((BSD-2-Clause AND BSD-3-Clause) OR GPL-2.0-only) AND ((GPL-2.0-or-later AND LGPL-3.0-or-later) OR GPL-2.0-or-later OR LGPL-3.0-or-later) AND (Apache-2.0 OR BSD-2-Clause OR MIT) AND (Apache-2.0 OR BSD-2-Clause) AND (Apache-2.0 OR BSD-3-Clause) AND (Apache-2.0 OR BSL-1.0) AND (Apache-2.0 OR MIT) AND (BSD-2-Clause OR GPL-2.0-or-later) AND (BSD-3-Clause OR GPL-2.0-only) AND (BSD-3-Clause OR GPL-2.0-or-later OR LGPL-3.0-or-later) AND (BSD-3-Clause OR GPL-2.0-or-later) AND (BSD-3-Clause OR LGPL-2.1-or-later) AND (GPL-2.0-only OR Vim) AND (GPL-2.0-or-later OR LGPL-2.1-or-later) AND (GPL-2.0-or-later OR LGPL-3.0-or-later) AND (MIT OR Unlicense) AND 0BSD AND AMD-newlib AND Apache-2.0 AND Apache-2.0 WITH LLVM-Exception AND Apache-2.0 WITH Swift-exception AND BSD-1-Clause AND BSD-2-Clause AND BSD-2-Clause-Darwin AND BSD-2-Clause-FreeBSD AND BSD-2-Clause-Views AND BSD-2-Clause-first-lines AND BSD-3-Clause AND BSD-4-Clause AND BSD-4-Clause-UC AND BSD-Attribution-HPND-disclaimer AND BSD-Source-Code AND BSL-1.0 AND Brian-Gladman-2-Clause AND CC-BY-4.0 AND CC-PDDC AND CC0-1.0 AND CMU-Mach AND CMU-Mach-nodoc AND FSFAP AND FSFUL AND FSFULLR AND FSFULLRWD AND GFDL-1.1-only AND GFDL-1.1-or-later AND GFDL-1.3-invariants-or-later AND GFDL-1.3-no-invariants-or-later AND GFDL-1.3-only AND GFDL-1.3-or-later AND GPL-1.0-only AND GPL-1.0-or-later AND GPL-2.0-only AND GPL-2.0-only WITH Classpath-exception-2.0 AND GPL-2.0-or-later AND GPL-2.0-or-later WITH GCC-exception-2.0 AND GPL-2.0-or-later WITH GNU-compiler-exception AND GPL-2.0-or-later WITH Libtool-exception AND GPL-3.0-or-later AND GPL-3.0-or-later WITH Autoconf-exception-generic-3.0 AND GPL-3.0-or-later WITH GCC-exception-3.1 AND GPL-3.0-or-later WITH Texinfo-exception AND HP-1986 AND HPND AND HPND-Intel AND HPND-Markus-Kuhn AND HPND-SMC AND HPND-export-US AND HPND-export-US-acknowledgement AND HPND-export-US-modify AND HPND-export2-US AND HPND-merchantability-variant AND ISC AND ISC-Veillard AND Inner-Net-2.0 AND LGPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later AND LGPL-2.1-or-later WITH GCC-exception-2.0 AND LGPL-2.1-or-later WITH GNU-compiler-exception AND LGPL-3.0-or-later AND LicenseRef-Callaway-BSD AND LicenseRef-Fedora-Public-Domain AND LicenseRef-Nmap AND LicenseRef-Not-Copyrightable AND Linux-man-pages-copyleft-2-para AND MIT AND MIT-CMU AND MIT-Modern-Variant AND MIT-open-group AND MPL-2.0 AND Martin-Birgmeier AND NTP AND OAR AND OLDAP-2.8 AND OPUBL-1.0 AND OpenVision AND PSF-2.0 AND Python-2.0.1 AND SISSL AND SMLNJ AND SunPro AND Unicode-3.0 AND Unicode-DFS-2016 AND Vim AND W3C AND X11 AND ZPL-2.1 AND Zlib AND blessing AND curl AND dtoa" \
      org.opencontainers.image.base.name="registry.fedoraproject.org/fedora:44" \
      org.opencontainers.image.base.digest="sha256:b41ade077b5e1c683a42508e6a5735a85a07f22fd9840fa5738df83a2e77acba"

RUN dnf install -y \
        --setopt=install_weak_deps=False \
        --setopt=gpgcheck=1 \
        iputils-0:20250605-2.fc44.x86_64 \
        nmap-4:7.92-11.fc44.x86_64 \
        bind-utils-32:9.18.51^git20261102.973d8646-3.fc44.x86_64 \
        whois-0:5.6.6-1.fc44.x86_64 \
        python3-0:3.14.11-1.fc44.x86_64 \
        python3-mcp-0:1.26.0-1.fc44.noarch \
        python3-cryptography-0:50.0.0-1.fc44.x86_64 \
        python3-jwt+crypto-0:2.10.1-3.fc44.noarch \
        python3-httpx-0:0.28.1-11.fc44.noarch \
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
        | /usr/bin/python3 -I -S - \
    && rm -rf /usr/share/nmap/scripts \
    && groupadd --gid 10001 --system netrecon \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin netrecon \
    && mkdir -p /etc/netrecon && chmod 0555 /etc/netrecon \
    && mkdir -p /etc/netrecon/nmap-empty/scripts && : > /etc/netrecon/nmap-empty/scripts/script.db && chown -R 0:0 /etc/netrecon && chmod 0555 /etc/netrecon/nmap-empty /etc/netrecon/nmap-empty/scripts && chmod 0444 /etc/netrecon/nmap-empty/scripts/script.db \
    && mkdir -p /run/secrets && chmod 0555 /run/secrets \
    && chown 0:0 /run/secrets \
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

RUN PURELIB="$(/usr/bin/python3 -I -c 'import sysconfig; print(sysconfig.get_path("purelib", "rpm_prefix"))')" \
    && mkdir -p "${PURELIB}" \
    && cp -a /app/src/netrecon_mcp "${PURELIB}/netrecon_mcp" \
    && chown -R 0:0 "${PURELIB}/netrecon_mcp" \
    && find "${PURELIB}/netrecon_mcp" -type d -exec chmod 0555 {} + \
    && find "${PURELIB}/netrecon_mcp" -type f -exec chmod 0444 {} + \
    && chown -R 0:0 /app \
    && find /app -type d -exec chmod 0555 {} + \
    && find /app -type f -exec chmod 0444 {} +

ENV MCP_TRANSPORT=streamable-http \
    MCP_BIND_HOST=127.0.0.1 \
    MCP_BIND_PORT=8080

# Docker HEALTHCHECK is intentionally omitted: Podman OCI images do not support it natively,
# and /mcp has no anonymous health endpoint under the no-anonymous directive.
# The container runtime or host supervisor manages liveness.
EXPOSE 8080

USER 10001:10001
WORKDIR /app

ENTRYPOINT ["/usr/bin/python3", "-I", "-u", "-B", "-m", "netrecon_mcp"]
