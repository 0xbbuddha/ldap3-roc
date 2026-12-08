# A Samba Active Directory domain controller for ldap3-roc's live tests (NTLM,
# AD behaviour). Built here on a distribution base, as the OpenLDAP image is,
# rather than pulled as a third-party image. Domain EXAMPLE / example.test.
# Every password here is a test value seeded for this container only.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        samba samba-ad-dc samba-ad-provision winbind ldb-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/samba/smb.conf

# xattr_tdb keeps sysvol ACLs in a database, so provisioning needs no
# privileged xattr support from the container's filesystem. Plain LDAP simple
# binds are allowed (require strong auth = no) because the basic-cli adapter
# has no TLS; a default DC refuses them.
RUN samba-tool domain provision \
        --realm=EXAMPLE.TEST --domain=EXAMPLE --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --host-name=dc1 \
        --adminpass='Admin-Passw0rd!' \
        --option="vfs objects = dfs_samba4 acl_xattr xattr_tdb" \
        --option="ldap server require strong auth = no" \
        --option="tls enabled = yes" \
        --option="tls keyfile = /var/lib/samba/private/tls/key.pem" \
        --option="tls certfile = /var/lib/samba/private/tls/cert.pem" \
        --option="tls cafile = /var/lib/samba/private/tls/ca.pem" \
    && sed -i 's/^\[global\]$/[global]\n\tldap server require strong auth = no/' /etc/samba/smb.conf \
    && samba-tool user create alice 'Alice-Passw0rd!' --given-name=Alice --surname=Example \
    && samba-tool user create bob 'Bob-Passw0rd!' --given-name=Bob --surname=Example \
    && samba-tool group add staff \
    && samba-tool group addmembers staff alice,bob

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 389 636
HEALTHCHECK --interval=2s --timeout=3s --retries=60 \
    CMD ldbsearch -H ldap://127.0.0.1 -s base -b "" defaultNamingContext >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/entrypoint.sh"]
