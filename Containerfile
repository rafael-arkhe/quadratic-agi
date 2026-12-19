# syntax=docker/dockerfile:1.7

# =============================================================================
# ARKHEOS — Containerfile bootc + composefs + sealed UKI
# Base: Debian Trixie (snapshot pinado)
# =============================================================================

ARG DEBIAN_SNAPSHOT=20261031T000000Z
ARG SOURCE_DATE_EPOCH=1787836800
ARG GIT_REVISION=unknown
ARG IMAGE_CREATED=2026-08-27T13:20:00Z

# -----------------------------------------------------------------------------
# Stage 0: compilação reprodutível dos pacotes Debian locais (packages/*)
# -----------------------------------------------------------------------------
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 AS deb-builder

ARG DEBIAN_SNAPSHOT
ARG SOURCE_DATE_EPOCH

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV DEB_BUILD_OPTIONS=reproducible=+fixfilepath
ENV TZ=UTC
ENV LC_ALL=C.UTF-8
ENV LANG=C.UTF-8

RUN rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie main" \
    > /etc/apt/sources.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie-updates main" \
    >> /etc/apt/sources.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ trixie-security main" \
    >> /etc/apt/sources.list

RUN apt-get update && apt-get install -y --no-install-recommends \
        dpkg-dev \
        debhelper \
    && rm -rf /var/lib/apt/lists/*

COPY packages /build/packages

RUN mkdir -p /out && \
    BUILT=0 && \
    for pkg_dir in $(find /build/packages -mindepth 1 -maxdepth 1 -type d | LC_ALL=C sort); do \
        if [ -f "${pkg_dir}/debian/control" ]; then \
            (cd "${pkg_dir}" && dpkg-buildpackage -b -uc -us) && \
            BUILT=$((BUILT + 1)); \
        fi; \
    done && \
    if [ "${BUILT}" -gt 0 ]; then \
        find /build/packages -maxdepth 1 -type f -name '*.deb' -exec cp -p {} /out/ \; && \
        test -n "$(find /out -maxdepth 1 -type f -name '*.deb')"; \
    fi

# -----------------------------------------------------------------------------
# Stage 1: rootfs base (Debian snapshot pinado)
# -----------------------------------------------------------------------------
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 AS rootfs

ARG DEBIAN_SNAPSHOT
ARG SOURCE_DATE_EPOCH

# Reprodutibilidade: pin do snapshot + epoch
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
ENV DEB_BUILD_OPTIONS=reproducible=+fixfilepath
ENV TZ=UTC
ENV LC_ALL=C.UTF-8
ENV LANG=C.UTF-8

# Snapshot imutável (nunca deb.debian.org)
RUN rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie main" \
    > /etc/apt/sources.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}/ trixie-updates main" \
    >> /etc/apt/sources.list && \
    echo "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}/ trixie-security main" \
    >> /etc/apt/sources.list

COPY --from=deb-builder /out/ /tmp/local-debs/

RUN LOCAL_DEBS="$(find /tmp/local-debs -maxdepth 1 -type f -name '*.deb' | LC_ALL=C sort)" && \
    apt-get update && apt-get install -y --no-install-recommends \
        systemd systemd-boot systemd-resolved \
        linux-image-amd64 \
        systemd-boot-efi \
        dracut \
        composefs \
        erofs-utils \
        fsverity-utils \
        ca-certificates \
        curl \
        jq \
        openssl \
        python3 \
        tpm2-tools \
        systemd-cryptenroll \
        bootc \
        ${LOCAL_DEBS} \
    && rm -rf /tmp/local-debs /var/lib/apt/lists/*

# Configuração de composefs (backend nativo)
RUN mkdir -p /usr/lib/ostree && \
    cat > /usr/lib/ostree/prepare-root.conf <<'EOF'
[composefs]
enabled = true
EOF

# Configuração de fs-verity (obrigatório por omissão)
RUN cat > /etc/composefs.conf <<'EOF'
[composefs]
verity = require
EOF

# systemd-pcrlock (política TPM)
RUN mkdir -p /etc/systemd && \
    cat > /etc/systemd/pcrlock.json <<'EOF'
{
  "pcr_banks": ["sha256"],
  "pcrs": [0, 4, 7, 11]
}
EOF

# UKI: kernel + initramfs + cmdline (o digest composefs é injectado no build)
RUN KVER="$(ls -1 /usr/lib/modules | head -n 1)" && \
    test -n "${KVER}" && \
    mkdir -p "/usr/lib/modules/${KVER}" && \
    dracut --force --no-hostonly --reproducible \
      --kver "${KVER}" \
      --add "composefs systemd" \
      --omit "nfs cifs iscsi" \
      "/usr/lib/modules/${KVER}/initramfs.img"

# Limpeza de artefactos não reprodutíveis
RUN find / -xdev -name '*.pyc' -delete 2>/dev/null || true && \
    find / -xdev -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true

# -----------------------------------------------------------------------------
# Stage 2: UKI selada (sealed image)
# -----------------------------------------------------------------------------
FROM rootfs AS uki-builder

ARG SOURCE_DATE_EPOCH

# Copia a árvore para /target (rootfs completo)
COPY --from=rootfs / /target

# Gera a UKI com o digest composefs pinado na cmdline.
# O bootc container ukify calcula o digest do composefs e gera a UKI.
# A assinatura Secure Boot é feita fora do container (CI com chave).
RUN KVER="$(ls -1 /target/usr/lib/modules | head -n 1)" && \
    test -n "${KVER}" && \
    mkdir -p /target/EFI/Linux && \
    bootc container ukify \
        --rootfs /target \
        --karg "rw" \
        --karg "console=ttyS0" \
        --karg "systemd.show_status=1" \
        -- \
        --output "/target/EFI/Linux/arkhe-${KVER}.efi" \
        --json pretty

# Lint fail-closed
RUN bootc container lint --fatal-warnings

# -----------------------------------------------------------------------------
# Stage 3: imagem final bootc
# -----------------------------------------------------------------------------
FROM rootfs

ARG SOURCE_DATE_EPOCH
ARG GIT_REVISION=unknown
ARG IMAGE_CREATED=2026-08-27T13:20:00Z

# Copia a UKI selada para staging e instala no directório real do kernel
COPY --from=uki-builder /target/EFI/Linux/ /tmp/uki-staging/
RUN KVER="$(ls -1 /usr/lib/modules | head -n 1)" && \
    test -n "${KVER}" && \
    UKI_SRC="$(find /tmp/uki-staging -maxdepth 1 -type f -name '*.efi' | head -n 1)" && \
    test -n "${UKI_SRC}" && \
    install -Dm0644 "${UKI_SRC}" "/usr/lib/modules/${KVER}/uki.efi" && \
    rm -rf /tmp/uki-staging

# Configuração de bootc (composefs backend)
RUN mkdir -p /usr/lib/bootc && \
    cat > /usr/lib/bootc/install.conf <<'EOF'
[install]
composefs = true
bootloader = systemd
EOF

# Configuração de boot (UKI)
RUN mkdir -p /etc/kernel && \
    cat > /etc/kernel/install.conf <<'EOF'
layout=uki
initrd_generator=dracut
uki_generator=ukify
EOF

# Label OCI
LABEL org.opencontainers.image.title="arkheos" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.source="https://github.com/arkhe-os/arkhe" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.revision="${GIT_REVISION}" \
      org.opencontainers.image.created="${IMAGE_CREATED}"

# Entrada (bootc não usa CMD, mas é boa prática)
CMD ["/sbin/init"]
