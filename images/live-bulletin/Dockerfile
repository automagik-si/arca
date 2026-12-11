# Private executive bulletin: generic, data-driven, stdlib-only.
# Every piece of content arrives at runtime through POST /api/sync and lives
# in /data/state.json. Nothing about any tenant is baked into this image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5177 \
    DATA_DIR=/data \
    ARCA_SECRETS_DIR=/run/arca-secrets

# Application code is owned by root and read-only for the runtime user.
# Runtime writes go only to /data (state volume) and /tmp.
COPY --chown=0:0 --chmod=0444 app/server.py app/oidc.py app/secrets.py app/pii_firewall.py /app/
COPY --chown=0:0 --chmod=0444 app/ui/index.html /app/ui/index.html

RUN chmod 0555 /app /app/ui \
 && mkdir -p /data \
 && chown 10001:10001 /data \
 && chmod 0700 /data

USER 10001:10001
WORKDIR /app
VOLUME ["/data"]
EXPOSE 5177

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python3", "-B", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5177/healthz', timeout=2).status == 200 else 1)"]

CMD ["python3", "-B", "/app/server.py"]
