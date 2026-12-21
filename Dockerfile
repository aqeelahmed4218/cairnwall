# Cairnwall: Caddy + Coraza WAF + OWASP CRS edge, Python control plane with local ML, demo app.
# Build:  docker build -t cairnwall .
# Run:    docker run -p 8080:8080 -e CAIRNWALL_ADMIN_PASSWORD=change-me -v cairnwall-data:/data cairnwall

# --- Stage 1: Caddy with the Coraza WAF plugin (embeds the OWASP Core Rule Set) ----------------
FROM caddy:2-builder AS caddy
# The builder grants the binary cap_net_bind_service (file capability). Hosts that run containers
# without that capability (e.g. Render) then refuse to exec it ("Operation not permitted"). We only
# listen on high ports, so write a plain copy without extended attributes.
RUN xcaddy build --with github.com/corazawaf/coraza-caddy/v2 \
 && cat /usr/bin/caddy > /caddy && chmod 0755 /caddy

# --- Stage 2: runtime ------------------------------------------------------------------------
FROM python:3.12-slim
COPY --from=caddy /caddy /usr/local/bin/caddy
WORKDIR /app
COPY index.html ./
COPY assets ./assets
COPY css ./css
COPY js ./js
COPY server ./server
COPY engine ./engine
COPY tools ./tools

ENV PORT=8080 \
    CAIRNWALL_DATA_DIR=/data \
    CAIRNWALL_CADDY=/usr/local/bin/caddy \
    CAIRNWALL_WAF_DIR=/app/engine/waf \
    CAIRNWALL_REQUIRE_PASSWORD=1 \
    XDG_DATA_HOME=/data/caddy \
    XDG_CONFIG_HOME=/data/caddy-config \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN useradd --system --uid 10001 cairnwall \
 && mkdir -p /data /app/engine/waf/generated \
 && chown -R cairnwall /data /app/engine/waf/generated \
 && caddy list-modules | grep -q http.handlers.waf
USER cairnwall
# Fail the build (not the deploy) if the unprivileged user cannot run Caddy.
RUN caddy version
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/healthz',timeout=4)"
CMD ["python", "-m", "server.run"]
