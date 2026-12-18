# UAO local release image (optional; not built/run by release check).
# Standard library only at runtime. Runs as a non-root user, binds
# loopback by default inside the container; publish explicitly and
# terminate TLS / supply identities via mounted 0600 files.
# Pin by digest before any production use: FROM python:3.12-slim@sha256:<digest>
# (digest must come from your registry; it is not invented here.)
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src \
    UAO_STATE=/data/uao-state.db UAO_QUEUE=/data/uao-queue.db \
    UAO_HOST=127.0.0.1 UAO_PORT=8765
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY docs ./docs
COPY capabilities ./capabilities
RUN useradd --system --home /data --shell /usr/sbin/nologin uao \
 && mkdir -p /data && chown -R uao:uao /data && chmod -R a-w /app
USER uao
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import ssl,urllib.request; ctx=ssl._create_unverified_context(); urllib.request.urlopen('https://127.0.0.1:8765/api/health', timeout=4, context=ctx)" || python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=4)" || exit 1
ENTRYPOINT ["python3", "-m", "uao"]
CMD ["serve"]
