# DevContainer Unificado Multi-Toolchain do Ecossistema Arkhe
# Paridade com runners Linux de CI (arkhe-chain e quadratic-agi):
#   - Rust 1.100.1 (rustfmt, clippy, target wasm32-unknown-unknown)
#   - uv 0.13.10 + Python 3.12
#   - Node.js 24.x + pnpm 11.25.0
#   - Foundry v1.10.1 (forge, cast, anvil, chisel) com verificação SHA-256

FROM ghcr.io/astral-sh/uv:0.14.0 AS uv_stage
FROM docker.io/library/node:26-bookworm-slim AS node_stage

FROM docker.io/library/rust:1.100.1-bookworm AS base

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG TARGETARCH
ARG USERNAME=vscode
ARG USER_UID=1000
ARG USER_GID=1000
ARG PNPM_VERSION=11.25.0
ARG PYTHON_VERSION=3.12
ARG FOUNDRY_VERSION=v1.10.1
# Hash canônico de rafael-arkhe/arkhe-chain/architecture-registry.toml ([toolchain.solidity])
ARG FOUNDRY_LINUX_AMD64_SHA256=577ba5548f74748c7e75bd324a98084b8812b1a34001b5c9527c832975ad06bc

ENV DEBIAN_FRONTEND=noninteractive \
    UV_PYTHON_INSTALL_DIR=/opt/uv/python \
    UV_PYTHON=3.12 \
    UV_LINK_MODE=copy \
    CARGO_TERM_COLOR=always

# 1. Dependências de sistema alinhadas aos runners Linux de CI
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        git \
        jq \
        libssl-dev \
        make \
        pkg-config \
        protobuf-compiler \
        python3 \
        python3-pip \
        python3-venv \
        unzip \
    && rm -rf /var/lib/apt/lists/*

# 2. Componentes Rust (1.100.1) e target WASM para contratos CosmWasm e verificador
RUN rustup component add rustfmt clippy \
    && rustup target add wasm32-unknown-unknown

# 3. uv (binário oficial fixado em 0.13.10) + Python 3.12 gerenciado pelo uv
COPY --from=uv_stage /uv /uvx /usr/local/bin/
RUN mkdir -p "${UV_PYTHON_INSTALL_DIR}" \
    && uv python install "${PYTHON_VERSION}" \
    && chmod -R a+rX /opt/uv

# 4. Node.js 24.x + pnpm 11.25.0 (fixado conforme package.json)
COPY --from=node_stage /usr/local/bin/node /usr/local/bin/node
COPY --from=node_stage /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && npm install -g "pnpm@${PNPM_VERSION}" \
    && npm cache clean --force

# 5. Foundry v1.10.1 com verificação obrigatória de integridade SHA-256 (fail-closed)
RUN set -euo pipefail \
    && arch="${TARGETARCH:-$(dpkg --print-architecture)}" \
    && if [ "${arch}" != "amd64" ]; then \
         echo "FAIL_CLOSED: arquitetura '${arch}' sem hash SHA-256 fixado em architecture-registry.toml para Foundry ${FOUNDRY_VERSION}." >&2; \
         exit 1; \
       fi \
    && tarball="/tmp/foundry_${FOUNDRY_VERSION}_linux_amd64.tar.gz" \
    && curl --fail --location --silent --show-error --retry 3 \
         "https://github.com/foundry-rs/foundry/releases/download/${FOUNDRY_VERSION}/foundry_${FOUNDRY_VERSION}_linux_amd64.tar.gz" \
         -o "${tarball}" \
    && echo "${FOUNDRY_LINUX_AMD64_SHA256}  ${tarball}" | sha256sum -c - \
    && tar -xzf "${tarball}" -C /usr/local/bin \
    && rm -f "${tarball}" \
    && forge --version \
    && anvil --version

# 6. Usuário não-root padrão para DevContainers com acesso aos caches de toolchain (sem sudo na base)
RUN groupadd --gid "${USER_GID}" "${USERNAME}" \
    && useradd --uid "${USER_UID}" --gid "${USER_GID}" -m -s /bin/bash "${USERNAME}" \
    && printf 'export PATH="/usr/local/cargo/bin:$PATH"\n' > /etc/profile.d/arkhe-toolchains.sh \
    && chmod 0644 /etc/profile.d/arkhe-toolchains.sh \
    && chown -R "${USER_UID}:${USER_GID}" /usr/local/cargo /usr/local/rustup /opt/uv

USER ${USERNAME}
WORKDIR /workspaces

# Estágio local de desenvolvimento: mantém sudo sem senha apenas para ergonomia no DevContainer local
FROM base AS dev

ARG USERNAME=vscode

USER root
RUN apt-get update && apt-get install -y --no-install-recommends \
        sudo \
    && rm -rf /var/lib/apt/lists/* \
    && echo "${USERNAME} ALL=(root) NOPASSWD:ALL" > "/etc/sudoers.d/${USERNAME}" \
    && chmod 0440 "/etc/sudoers.d/${USERNAME}"

USER ${USERNAME}
WORKDIR /workspaces

# Estágio final padrão (fail-closed) publicado no GHCR: sem sudo nem escalação NOPASSWD
FROM base AS published

ARG USERNAME=vscode

USER ${USERNAME}
WORKDIR /workspaces
