# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS base

ARG TRIVY_VERSION=0.57.2
ARG GITLEAKS_VERSION=8.21.2
ARG COSIGN_VERSION=2.4.1
ARG DOCKER_VERSION=27.3.1
ARG TARGETARCH=amd64

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git jq tini libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Scanner and signing binaries. They are pinned so an image digest maps to a
# known set of scanner versions.
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) trivy_arch="64bit"; gitleaks_arch="x64"; cosign_arch="amd64"; docker_arch="x86_64" ;; \
      arm64) trivy_arch="ARM64"; gitleaks_arch="arm64"; cosign_arch="arm64"; docker_arch="aarch64" ;; \
      *) echo "unsupported arch ${TARGETARCH}"; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz" \
      | tar -xz -C /usr/local/bin trivy; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${cosign_arch}" \
      -o /usr/local/bin/cosign; \
    chmod +x /usr/local/bin/cosign; \
    curl -fsSL "https://download.docker.com/linux/static/stable/${docker_arch}/docker-${DOCKER_VERSION}.tgz" \
      | tar -xz --strip-components=1 -C /usr/local/bin docker/docker; \
    trivy --version; gitleaks version; cosign version; docker --version

WORKDIR /app
COPY requirements.txt pyproject.toml README.md ./
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir "semgrep>=1.90,<2"

COPY fullcowl ./fullcowl
COPY alembic.ini ./
COPY migrations ./migrations
COPY policies ./policies

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin fullcowl \
    && mkdir -p /var/lib/fullcowl/workspaces /var/cache/fullcowl/scanners \
    && chown -R fullcowl:fullcowl /var/lib/fullcowl /var/cache/fullcowl
USER fullcowl

EXPOSE 8000
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["uvicorn", "fullcowl.api:app", "--host", "0.0.0.0", "--port", "8000"]
