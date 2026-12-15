# OpenLDAP for ldap3-roc's live tests. Our own image on a distribution base:
# the ready-made OpenLDAP test images are archived or stale.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /etc/ldap/slapd.d /var/lib/ldap/* \
    && mkdir -p /etc/ldap/tls /run/slapd

COPY slapd.conf /etc/ldap/slapd.conf
COPY seed.ldif /seed.ldif
COPY entrypoint.sh /entrypoint.sh

RUN slapadd -f /etc/ldap/slapd.conf -l /seed.ldif \
    && chown -R openldap:openldap /var/lib/ldap /run/slapd \
    && chmod +x /entrypoint.sh

EXPOSE 389 636
HEALTHCHECK --interval=2s --timeout=2s --retries=30 \
    CMD ldapsearch -x -H ldap://127.0.0.1 -b "" -s base namingContexts >/dev/null || exit 1
ENTRYPOINT ["/entrypoint.sh"]
