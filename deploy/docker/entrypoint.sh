#!/bin/sh
# Starts the API server and Nginx. If either stops, the container stops, so that
# the container runtime notices and restarts it.
set -eu

case "$CYPHRNEX_TLS" in
  manual) scheme=https port=8443 ;;
  # For localhost, or behind a reverse proxy that terminates TLS.
  off) scheme=http port=8080 ;;
  *) echo "error: CYPHRNEX_TLS must be manual or off" >&2; exit 1 ;;
esac

if [ "${1:-}" = health ]; then
  # The certificate is issued for the public name, not for localhost.
  exec wget -q -O /dev/null --no-check-certificate "$scheme://127.0.0.1:$port/api/health/ready"
fi

if [ "$CYPHRNEX_TLS" = manual ]; then
  for file in /certs/tls.crt /certs/tls.key; do
    if [ ! -r "$file" ]; then
      echo "error: $file is missing or not readable by user $(id -u)" >&2
      exit 1
    fi
  done
fi

# The own certificate authority of a company, for its directory or identity provider.
if [ -e /certs/ca.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt > /tmp/authorities.crt
  export SSL_CERT_FILE=/tmp/authorities.crt
fi

nginx -t -q -c "/etc/cyphrnex/$CYPHRNEX_TLS.conf"

cyphrnex-server &
server=$!
nginx -c "/etc/cyphrnex/$CYPHRNEX_TLS.conf" -g 'daemon off;' &
proxy=$!
# A failing backup is reported, but must not take the vault offline.
if [ -n "${CYPHRNEX_BACKUP_RECIPIENT:-}" ]; then
  backup schedule &
fi

stopping=
stop() {
  stopping=1
  kill -QUIT "$proxy" 2>/dev/null || true
  kill -TERM "$server" 2>/dev/null || true
}
trap stop TERM INT

while kill -0 "$server" 2>/dev/null && kill -0 "$proxy" 2>/dev/null; do
  # `wait` returns early when a signal arrives, a plain sleep would delay it.
  sleep 1 &
  wait $! || true
done

status=0
if [ -z "$stopping" ]; then
  echo "error: a process ended unexpectedly" >&2
  status=1
  stop
fi
wait "$proxy" || true
wait "$server" || true
exit "$status"
