# The scanner: Vers and its tools behind a firewall. No database access.
# Versions are pinned so that a rebuild changes only the Ubuntu packages.
FROM projectdiscovery/httpx:latest@sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360 AS httpx
FROM projectdiscovery/nuclei:latest@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS node
FROM chromedp/headless-shell:stable@sha256:4e0b5aa7371da0f37d5aec4287254ee074753ad220a25206332a11459ae2e0b0 AS browser

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
ARG RETIRE_VERSION=6.1.3
# The list of known JavaScript libraries. Take the newest commit for each release.
ARG RETIRE_DATA_COMMIT=59fe6ea7f2349ceac1fcdfaefa5b499fb733d820
ARG NUCLEI_TEMPLATES_VERSION=10.3.2
ARG PLAYWRIGHT_VERSION=1.63.0
ARG ACORN_VERSION=8.19.2
ARG ACORN_WALK_VERSION=8.3.5
ARG WAPPALYZERGO_VERSION=0.3.15
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv ca-certificates curl jq iptables whatweb \
      libnss3 libexpat1 libuuid1 libasound2t64 fontconfig fonts-liberation \
 && rm -rf /var/lib/apt/lists/*

# In a folder of their own, first on the scan's PATH: the Python package "httpx" also
# installs a command named httpx, and Vers needs ProjectDiscovery's.
COPY --from=httpx /usr/local/bin/httpx /opt/tools/bin/
COPY --from=nuclei /usr/local/bin/nuclei /opt/tools/bin/
COPY --from=node /usr/local/bin/node /usr/local/bin/
COPY --from=node /usr/local/lib/node_modules/npm /opt/npm
RUN node /opt/npm/bin/npm-cli.js install --prefix /opt/retire --no-audit --no-fund retire@${RETIRE_VERSION} \
 && node /opt/npm/bin/npm-cli.js install --prefix /opt/playwright --no-audit --no-fund \
      playwright-core@${PLAYWRIGHT_VERSION} acorn@${ACORN_VERSION} acorn-walk@${ACORN_WALK_VERSION} \
 && rm -rf /opt/npm /root/.npm \
 && curl -fsSL --retry 5 --retry-all-errors -o /opt/retire/repository.json \
      https://raw.githubusercontent.com/RetireJS/retire.js/${RETIRE_DATA_COMMIT}/repository/jsrepository-v4.json
# The browser that opens the page, and the public list of technologies it is compared with.
COPY --from=browser /headless-shell /opt/browser
RUN mkdir -p /opt/vers && curl -fsSL --retry 5 --retry-all-errors -o /opt/vers/fingerprints_data.json \
      https://raw.githubusercontent.com/projectdiscovery/wappalyzergo/v${WAPPALYZERGO_VERSION}/fingerprints_data.json
# Only the technology templates: Vers uses no others, and none that test for vulnerabilities.
RUN mkdir -p /opt/tool-home/nuclei-templates \
 && curl -fsSL --retry 5 --retry-all-errors https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz \
  | tar -xz -C /opt/tool-home/nuclei-templates --strip-components=1 \
      nuclei-templates-${NUCLEI_TEMPLATES_VERSION}/http/technologies
COPY docker/scanner/retire.sh /opt/tools/bin/retire
COPY docker/scanner/node.sh /opt/tools/bin/node
COPY docker/scanner/entrypoint.sh /entrypoint.sh
COPY --from=vers vers browser-detect.js bundle-detect.js own-fingerprints.json *.db *.tsv *.tsv.gz /opt/vers/

WORKDIR /app
COPY docker/requirements.txt pyproject.toml README.md ./
COPY src/ src/
# A Windows checkout can turn line endings into CRLF, which breaks shell scripts.
RUN sed -i 's/\r$//' /opt/vers/vers /opt/tools/bin/retire /opt/tools/bin/node /entrypoint.sh \
 && chmod 755 /opt/vers/vers /opt/tools/bin/* /entrypoint.sh \
 && python3 -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt \
 && /venv/bin/pip install --no-cache-dir --no-deps . && /venv/bin/pip check \
 && useradd --system --no-create-home scanner && chown -R scanner /opt/tool-home
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["/entrypoint.sh"]
