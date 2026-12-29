ARG BASE_IMAGE
FROM node:22-bookworm-slim AS compilacion
WORKDIR /compilacion
# las dependencias, en su propia capa: solo se reinstalan (unos 3 min) si cambia package*.json
COPY frontend/package*.json ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY frontend/ ./
RUN npm run build
# comprimidos una sola vez, aquí y al máximo, para que Nginx los entregue tal cual (gzip_static)
RUN find dist -type f \( -name '*.js' -o -name '*.css' -o -name '*.json' -o -name '*.txt' \) -size +1k -exec gzip -9 -n -k {} +

FROM ${BASE_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/mtandazo35/IDS_MAAT-Docker" \
      org.opencontainers.image.version="${VERSION}" \
      ids-maat.componente="web"
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx curl; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10510 ids-web; \
    useradd -u 10510 -g 10510 -M -d /nonexistent -s /usr/sbin/nologin ids-web; \
    mkdir -p /run/ids-web; \
    chown 10510:10510 /run/ids-web
COPY --from=compilacion /compilacion/dist/ /usr/share/ids-web/
COPY images/web/rootfs/ /
RUN chmod 0755 /usr/local/bin/entrypoint-web /usr/local/bin/salud-web
USER 10510:10510
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=10s --retries=3 CMD ["/usr/local/bin/salud-web"]
ENTRYPOINT ["/usr/local/bin/entrypoint-web"]
