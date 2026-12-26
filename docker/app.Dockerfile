# The web app and the worker: one image, two commands.
FROM node:22-bookworm-slim AS website
WORKDIR /website
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM ubuntu:24.04
# Pango is for the PDF reports (WeasyPrint).
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv ca-certificates \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ src/
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir ".[pdf]"
COPY data/ data/
COPY --from=website /website/dist website/
ENV PATH=/venv/bin:$PATH DARKWATCH_STATIC=/app/website PYTHONUNBUFFERED=1
RUN useradd --system --no-create-home darkwatch
USER darkwatch
CMD ["darkwatch", "web", "--host", "0.0.0.0"]
