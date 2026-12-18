# SPDX-License-Identifier: GPL-3.0-or-later

# Reproducible Linux development environment for RNarchive on Debian 12.10.
# Build from the repository root:
#   docker build -f docker/debian-12.10.Dockerfile -t rnarchive-dev:debian-12.10 .

ARG DEBIAN_IMAGE=debian:12.10-slim
FROM ${DEBIAN_IMAGE}

ARG RUST_VERSION=1.100.1
ARG NASM_VERSION=3.02
ARG RUSTUP_DIST_SERVER=https://rsproxy.cn
ARG RUSTUP_UPDATE_ROOT=https://rsproxy.cn/rustup

ENV RUSTUP_HOME=/opt/rust/rustup \
    CARGO_HOME=/opt/rust/cargo \
    RUSTUP_DIST_SERVER=${RUSTUP_DIST_SERVER} \
    RUSTUP_UPDATE_ROOT=${RUSTUP_UPDATE_ROOT} \
    PATH=/opt/rust/cargo/bin:${PATH}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gcc \
        gcc-multilib \
        libc6-dev \
        libc6-dev-i386 \
        make \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# rustup-init is obtained over TLS and used only to install the pinned toolchain.
RUN curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o /tmp/rustup-init.sh \
    && sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal \
        --default-toolchain "${RUST_VERSION}" --component rustfmt --component clippy \
    && rm -f /tmp/rustup-init.sh \
    && rustup target add --toolchain "${RUST_VERSION}" \
        x86_64-unknown-linux-gnu i686-unknown-linux-gnu

# NASM is built from the pinned upstream source release; Debian 12 ships an
# older package than the project toolchain baseline.
RUN curl -fsSL "https://www.nasm.us/pub/nasm/releasebuilds/${NASM_VERSION}/nasm-${NASM_VERSION}.tar.xz" \
        -o /tmp/nasm.tar.xz \
    && tar -xJf /tmp/nasm.tar.xz -C /tmp \
    && cd "/tmp/nasm-${NASM_VERSION}" \
    && ./configure --prefix=/usr/local \
    && make -j"$(nproc)" \
    && make install \
    && cd / \
    && rm -rf /tmp/nasm.tar.xz "/tmp/nasm-${NASM_VERSION}" \
    && nasm -v

WORKDIR /workspace
