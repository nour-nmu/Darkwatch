# The scanner: Vers and its tools behind a firewall. No database access.
# Versions are pinned so that a rebuild changes only the Ubuntu packages.
FROM projectdiscovery/httpx:latest@sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360 AS httpx
FROM projectdiscovery/nuclei:latest@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS node

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
ARG RETIRE_VERSION=6.1.3
# The list of known JavaScript libraries. Take the newest commit for each release.
ARG RETIRE_DATA_COMMIT=59fe6ea7f2349ceac1fcdfaefa5b499fb733d820
ARG NUCLEI_TEMPLATES_VERSION=10.3.2
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv ca-certificates curl jq iptables whatweb \
 && rm -rf /var/lib/apt/lists/*

# In a folder of their own, first on the scan's PATH: the Python package "httpx" also
# installs a command named httpx, and Vers needs ProjectDiscovery's.
COPY --from=httpx /usr/local/bin/httpx /opt/tools/bin/
COPY --from=nuclei /usr/local/bin/nuclei /opt/tools/bin/
COPY --from=node /usr/local/bin/node /usr/local/bin/
COPY --from=node /usr/local/lib/node_modules/npm /opt/npm
RUN node /opt/npm/bin/npm-cli.js install --prefix /opt/retire --no-audit --no-fund retire@${RETIRE_VERSION} \
 && rm -rf /opt/npm /root/.npm \
 && curl -fsSL -o /opt/retire/repository.json \
      https://raw.githubusercontent.com/RetireJS/retire.js/${RETIRE_DATA_COMMIT}/repository/jsrepository-v4.json
# Only the technology templates: Vers uses no others, and none that test for vulnerabilities.
RUN mkdir -p /opt/tool-home/nuclei-templates \
 && curl -fsSL https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz \
  | tar -xz -C /opt/tool-home/nuclei-templates --strip-components=1 \
      nuclei-templates-${NUCLEI_TEMPLATES_VERSION}/http/technologies
COPY docker/scanner/retire.sh /opt/tools/bin/retire
COPY docker/scanner/entrypoint.sh /entrypoint.sh
COPY --from=vers vers fingerprints.db release-files.tsv /opt/vers/

WORKDIR /app
COPY docker/requirements.txt pyproject.toml README.md ./
COPY src/ src/
# A Windows checkout can turn line endings into CRLF, which breaks shell scripts.
RUN sed -i 's/\r$//' /opt/vers/vers /opt/tools/bin/retire /entrypoint.sh \
 && chmod 755 /opt/vers/vers /opt/tools/bin/* /entrypoint.sh \
 && python3 -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt \
 && /venv/bin/pip install --no-cache-dir --no-deps . && /venv/bin/pip check \
 && useradd --system --no-create-home scanner && chown -R scanner /opt/tool-home
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["/entrypoint.sh"]
