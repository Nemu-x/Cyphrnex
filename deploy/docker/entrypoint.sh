#!/bin/sh
# Starts the API server and Nginx. If either stops, the container stops, so that
# the container runtime notices and restarts it.
set -eu

case "$CYPHRNEX_TLS" in
  manual) scheme=https port=8443 ;;
  acme)
    scheme=https port=8443
    # Without a certificate yet, only the API can be asked.
    if [ ! -e /data/tls/current/tls.crt ]; then scheme=http port=8081; fi
    ;;
  # For localhost, or behind a reverse proxy that terminates TLS.
  off) scheme=http port=8080 ;;
  *) echo "error: CYPHRNEX_TLS must be manual, acme or off" >&2; exit 1 ;;
esac

case "${1:-}" in
  health) question=/api/health/ready ;;
  # Without the server and its database.
  health-proxy) question=/index.html ;;
  *) question= ;;
esac
if [ -n "$question" ]; then
  # The certificate is issued for the public name, not for localhost.
  exec wget -q -O /dev/null --no-check-certificate "$scheme://127.0.0.1:$port$question"
fi

if [ "$CYPHRNEX_TLS" = manual ]; then
  # Either both files, or none: then the certificate comes from the administration. A folder
  # that cannot be read, or a link that leads nowhere, is a mistake and not "none".
  if [ -e /certs ] && { [ ! -r /certs ] || [ ! -x /certs ]; }; then
    echo "error: the folder certs is not readable by user $(id -u)" >&2
    exit 1
  fi
  exists() { [ -e "$1" ] || [ -L "$1" ]; }
  for file in /certs/tls.crt /certs/tls.key; do
    if [ ! -r "$file" ] && { exists /certs/tls.crt || exists /certs/tls.key; }; then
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

# Only these proxies may say where a request came from. Limits for each address need that.
: > /tmp/proxies.conf
if [ -n "${CYPHRNEX_TRUSTED_PROXIES:-}" ]; then
  case "$CYPHRNEX_TRUSTED_PROXIES" in
    *[!0-9A-Fa-f.:/,\ ]*)
      echo "error: CYPHRNEX_TRUSTED_PROXIES must be addresses or networks, separated by commas" >&2
      exit 1
      ;;
  esac
  for proxy in $(echo "$CYPHRNEX_TRUSTED_PROXIES" | tr ',' ' '); do
    echo "set_real_ip_from $proxy;" >> /tmp/proxies.conf
  done
  echo "real_ip_header X-Forwarded-For; real_ip_recursive on;" >> /tmp/proxies.conf
fi

config=/etc/cyphrnex/$CYPHRNEX_TLS.conf
if [ "$CYPHRNEX_TLS" = acme ]; then
  config=/tmp/nginx.conf
  mkdir -p /tmp/acme
  certificates configure
fi
if [ "$CYPHRNEX_TLS" = manual ]; then certificates prepare; fi
nginx -t -q -c "$config"

cyphrnex-server &
server=$!
nginx -c "$config" -g 'daemon off;' &
proxy=$!
# A failing backup is reported, but must not take the vault offline.
if [ -n "${CYPHRNEX_BACKUP_RECIPIENT:-}" ]; then
  backup schedule &
fi
if [ "$CYPHRNEX_TLS" = acme ]; then
  certificates schedule &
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
