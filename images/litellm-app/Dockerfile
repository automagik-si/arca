# LiteLLM v1.113.1, upstream multi-platform index.
ARG LITELLM_IMAGE=ghcr.io/berriai/litellm@sha256:e66ca4822ce39747f4e27137370bc426d49432d5f0097ea23dfc4aafa4980aab
FROM ${LITELLM_IMAGE}

USER root
# Wolfi's PostgreSQL packages require APK-managed OpenSSL 3 libraries and the
# PostgreSQL 17 provider of the versioned ecpg dependency.
RUN sed -i '/^!libssl3$/d; /^!libcrypto3$/d' /etc/apk/world \
    && /sbin/apk add --no-cache postgresql-17 postgresql-17-client ecpg-17 libpq-17 \
    && rm -rf /var/cache/apk/* \
    && for binary in postgres initdb pg_ctl pg_isready psql pg_controldata; do \
        "$binary" --version || exit 1; \
    done \
    && mkdir -p /data \
    && chown 65532:65532 /data
COPY --chmod=0755 entrypoint.sh /usr/local/bin/arca-litellm-app

USER 65532:65532
EXPOSE 4000/tcp
ENTRYPOINT ["/usr/local/bin/arca-litellm-app"]
