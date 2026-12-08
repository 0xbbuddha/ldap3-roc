#!/bin/sh
# Install the throwaway certificate (mounted read-only at /certs) with the
# ownership and mode slapd needs, then run slapd in the foreground.
set -eu
cp /certs/ca.crt /etc/ldap/tls/ca.crt
cp /certs/server.crt /etc/ldap/tls/server.crt
cp /certs/server.key /etc/ldap/tls/server.key
chown -R openldap:openldap /etc/ldap/tls
chmod 600 /etc/ldap/tls/server.key
exec slapd -d 256 -u openldap -g openldap -f /etc/ldap/slapd.conf -h "ldap:/// ldaps:///"
