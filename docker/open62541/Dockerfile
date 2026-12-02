# Pinned open62541 build with the GDS receiver driver used by the demo.
# Keep OPEN62541_REF in sync with .github/workflows/gds-push-open62541.yml.
FROM ubuntu:26.04 AS builder

ARG OPEN62541_REF=59f556e9920d76e8ecc6567b890003b54561d447

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        libssl-dev \
        python3 && \
    rm -rf /var/lib/apt/lists/*

RUN git clone https://github.com/open62541/open62541.git /opt/open62541 && \
    git -C /opt/open62541 checkout "${OPEN62541_REF}" && \
    git -C /opt/open62541 submodule update --init --depth 1 deps/ua-nodeset

RUN cmake -S /opt/open62541 -B /opt/open62541/build \
        -DCMAKE_BUILD_TYPE=Release \
        -DUA_BUILD_EXAMPLES=ON \
        -DUA_ENABLE_ENCRYPTION=OPENSSL \
        -DUA_ENABLE_DRIVER_GDS_RECEIVER=ON \
        -DUA_NAMESPACE_ZERO=FULL \
        -DUA_ENABLE_RBAC=ON \
        -DUA_ENABLE_SUBSCRIPTIONS=ON && \
    cmake --build /opt/open62541/build --target ci_server -j "$(nproc)" && \
    strip /opt/open62541/build/bin/examples/ci_server

FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive \
    OPEN62541_PKI_DIR=/pki \
    OPEN62541_TRUST_DIR=/trust

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        openssl && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/open62541/build/bin/examples/ci_server /usr/local/bin/ci_server
COPY docker/open62541/entrypoint.sh /usr/local/bin/open62541-entrypoint

RUN chmod 0755 /usr/local/bin/ci_server /usr/local/bin/open62541-entrypoint && \
    mkdir -p /pki /trust && \
    chown 65532:65532 /pki

USER 65532:65532

EXPOSE 4840

ENTRYPOINT ["/usr/local/bin/open62541-entrypoint"]
