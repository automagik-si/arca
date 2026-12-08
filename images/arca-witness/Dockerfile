FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
RUN set -eu; \
    ARCA_VERSION=0.105.0; \
    case "$TARGETARCH" in \
        amd64) arch=x86_64; sha256=8171dce932c9578faa5d91d36a441f9c37a00265f8af1a3e3c8dc3eb783805ce ;; \
        arm64) arch=aarch64; sha256=10573a0d3b8676040bddf1228d2b4cf842391af63c99ed9d2e829a43f155dc9b ;; \
        *) printf 'Unsupported target architecture: %s\n' "$TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/automagik-si/arca/releases/download/v${ARCA_VERSION}/arca-${ARCA_VERSION}-linux-${arch}" \
        --output /usr/local/bin/arca; \
    printf '%s  %s\n' "$sha256" /usr/local/bin/arca | sha256sum -c; \
    chmod 0755 /usr/local/bin/arca

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data \
    && chmod 0700 /data
COPY --from=builder /usr/local/bin/arca /usr/local/bin/arca

ENTRYPOINT ["/usr/local/bin/arca"]
CMD ["witness", "serve", "--state-dir", "/data"]
