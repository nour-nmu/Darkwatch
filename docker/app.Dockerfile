# The web app and the worker: one image, two commands.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS website
WORKDIR /website
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
# Pango is for the PDF reports (WeasyPrint).
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv ca-certificates \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY docker/requirements.txt pyproject.toml README.md ./
RUN python3 -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt
COPY src/ src/
RUN /venv/bin/pip install --no-cache-dir --no-deps . && /venv/bin/pip check
COPY data/ data/
COPY --from=website /website/dist website/
ENV PATH=/venv/bin:$PATH DARKWATCH_STATIC=/app/website PYTHONUNBUFFERED=1
RUN useradd --system --no-create-home darkwatch
USER darkwatch
CMD ["darkwatch", "web", "--host", "0.0.0.0"]
