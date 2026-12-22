# Omni, PostgreSQL 18 and NATS in one image, each from an upstream multi-platform index pinned by digest.
#
# omni-api at commit f4a34efbbcd1: the code of release v2.261214.4, which only raises version numbers after it. That
# release has no image of its own, so /info reports 2.261214.2.
ARG OMNI_IMAGE=ghcr.io/automagik-si/omni-api@sha256:600028540d2f74f471216d12e8c930b16f6043a2c2e9785d1dc82f51bfa853ad
# PostgreSQL 18.7 on Debian trixie, the release omni-api is built on.
ARG POSTGRES_IMAGE=docker.io/library/postgres@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
# NATS 2.14.10, the digest of templates/nats.json.
ARG NATS_IMAGE=docker.io/library/nats@sha256:311da47e2f31c26e99c623cd78d486a1e8ab039c49b32652770bb91a4f70512e

FROM ${NATS_IMAGE} AS nats

FROM ${POSTGRES_IMAGE} AS postgres
# The libraries PostgreSQL needs and omni-api does not have.
RUN mkdir -p /out/lib \
    && for lib in libicudata.so.76 libicui18n.so.76 libicuuc.so.76 liblber.so.2 libldap.so.2 libpq.so.5 \
        libreadline.so.8 libsasl2.so.2 liburing.so.2; do \
        cp -L /usr/lib/*-linux-gnu/"$lib" /out/lib/ || exit 1; \
    done

FROM ${OMNI_IMAGE}
USER root
COPY --from=nats /usr/local/bin/nats-server /usr/local/bin/nats-server
COPY --from=postgres /usr/lib/postgresql/18 /usr/lib/postgresql/18
COPY --from=postgres /usr/share/postgresql /usr/share/postgresql
COPY --from=postgres /out/lib /usr/local/lib/arca-postgres
COPY --chmod=0755 entrypoint.sh /usr/local/bin/arca-omni-app
RUN echo /usr/local/lib/arca-postgres > /etc/ld.so.conf.d/arca-postgres.conf \
    && ldconfig \
    && for binary in postgres initdb pg_ctl pg_isready psql pg_controldata; do \
        "/usr/lib/postgresql/18/bin/$binary" --version || exit 1; \
    done \
    && nats-server --version \
    && mkdir -p /data \
    && chown 1000:1000 /data

USER 1000:1000
EXPOSE 8882/tcp
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/arca-omni-app"]
