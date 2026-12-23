ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/mtandazo35/IDS_MAAT-Docker" \
      org.opencontainers.image.version="${VERSION}" \
      ids-maat.componente="dns"

RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends unbound dns-root-data ldnsutils; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd -g 10530 ids-dns; \
    useradd -u 10530 -g 10530 -M -d /nonexistent -s /usr/sbin/nologin ids-dns; \
    rm -f /etc/unbound/unbound.conf; \
    ln -s /run/unbound/unbound.conf /etc/unbound/unbound.conf

COPY rootfs/ /
RUN chmod 0755 /usr/local/bin/entrypoint-dns /usr/local/bin/salud-dns
ENTRYPOINT ["/usr/local/bin/entrypoint-dns"]
