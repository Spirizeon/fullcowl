# Sandbox image used for untrusted repository code.
#
# Build:
#   docker build -f deploy/runner/Dockerfile -t ghcr.io/fullcowl/runner:0.2.0 .
#
# Run through gVisor:
#   docker run --runtime=runsc ...
#
# The image intentionally contains common toolchains, not the Fullcowl
# application. Pin the digest in production and allow only this image in policy.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git jq \
        python3 python3-pip python3-venv \
        nodejs npm \
        golang-go \
        ripgrep \
        unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*

# A small, stable toolchain for common repository test commands.
RUN python3 -m pip install --break-system-packages --no-cache-dir \
        pytest pytest-asyncio coverage

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin runner || true

WORKDIR /workspace
USER 10001:10001

CMD ["/bin/sh", "-lc", "echo 'Fullcowl runner ready'; exec sleep infinity"]
