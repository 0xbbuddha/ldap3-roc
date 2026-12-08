#!/bin/sh
# Install the throwaway certificate (mounted read-only at /certs) where
# smb.conf points, with the mode Samba insists on, then run the DC in the
# foreground.
set -eu
mkdir -p /var/lib/samba/private/tls
cp /certs/server.key /var/lib/samba/private/tls/key.pem
cp /certs/server.crt /var/lib/samba/private/tls/cert.pem
cp /certs/ca.crt /var/lib/samba/private/tls/ca.pem
chmod 600 /var/lib/samba/private/tls/key.pem
exec samba --foreground --no-process-group --debug-stdout
