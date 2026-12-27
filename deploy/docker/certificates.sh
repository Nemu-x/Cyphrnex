#!/bin/sh
# Certificates for HTTPS. See docs/operations/docker.md.
#
# With CYPHRNEX_TLS=acme, from Let's Encrypt or another authority:
#   certificates renew [--force]   get a certificate if one is due, and use it
#   certificates schedule          do that twice a day. Started by the container
#
# With CYPHRNEX_TLS=manual, from the administrator:
#   certificates use <directory>   use a checked certificate. Started by the API server
#   certificates reset             forget it, and use the files in /certs again
#   certificates prepare           create a temporary one if there is none
#
# In both cases:
#   certificates configure         write the configuration of Nginx for the current state
set -eu
umask 077

if [ "${CYPHRNEX_TLS:-}" = manual ]; then
  storage=/data/certificates
  config=/etc/cyphrnex/manual.conf
else
  storage=/data/tls
  config=/tmp/nginx.conf
fi

configure() {
  if [ "${CYPHRNEX_TLS:-}" = manual ]; then
    # What an administrator uploaded counts more than the files, but a temporary one less.
    source=/certs
    if [ -e "$storage/current/tls.crt" ] \
      && { [ ! -e "$storage/current/temporary" ] || [ ! -e /certs/tls.crt ]; }; then
      source=$storage/current
    fi
    ln -sfn "$source" /tmp/certificate.next && mv -T /tmp/certificate.next /tmp/certificate
    return
  fi
  # Without a certificate, Nginx only answers the authority.
  mode=acme-setup
  if [ -e "$storage/current/tls.crt" ]; then mode=acme; fi
  cp "/etc/cyphrnex/$mode.conf" "$config.new" && mv "$config.new" "$config"
}

# The link changes in one step, so there is never half a certificate.
use() {
  ln -sfn "$1" "$storage/next" && mv -T "$storage/next" "$storage/current"
}

reload() {
  nginx -t -q -c "$config" && nginx -s reload -c "$config" || return 1
  # Nginx needs a moment for replacing its processes.
  for _ in 1 2 3 4 5; do
    sleep 1
    # Only Nginx: trouble of the database says nothing about a certificate.
    if entrypoint health-proxy; then return 0; fi
  done
  return 1
}

works() {
  configure && reload
}

# `set -e` has no effect in here, because every caller continues with `||`.
activate() {
  previous=$(readlink "$storage/current" || true)
  # Otherwise the old certificate would be tested, and pass for the new one.
  if ! use "$1" || [ "$(readlink "$storage/current")" != "$1" ]; then
    echo "error: the new certificate could not be stored" >&2
    return 1
  fi
  if works; then
    # Keeps the one before, everything older goes.
    find "$storage" -mindepth 1 -maxdepth 1 -type d \
      ! -path "$1" ! -path "${previous:-$1}" -exec rm -r {} + \
      || echo "warning: an old certificate could not be deleted from $storage" >&2
    echo "certificate: a new one is in use"
    return 0
  fi
  echo "error: Nginx does not accept the new certificate, going back" >&2
  if [ -n "$previous" ]; then use "$previous"; else rm "$storage/current"; fi
  works || true
  rm -r "$1"
  return 1
}

# Two at the same time would undo each other.
lock() {
  mkdir -p "$storage"
  exec 9> "$storage/lock"
  flock -n 9 || { echo "error: another change is running" >&2; return 1; }
}

renew() {
  lock || return 1
  # Stays if anything goes wrong. Administrators see it in the web vault.
  : > "$storage/failed"
  candidate=$(cyphrnex-server certificate "$@") || return 1
  if [ -n "$candidate" ]; then activate "$candidate" || return 1; fi
  rm "$storage/failed"
}

only() {
  if [ "${CYPHRNEX_TLS:-}" != "$1" ]; then
    echo "error: only with CYPHRNEX_TLS=$1" >&2
    exit 2
  fi
}

case "${1:-}" in
  configure) configure ;;
  renew)
    only acme
    shift
    renew "$@"
    ;;
  schedule)
    only acme
    while true; do
      # Authorities limit failures for each hour, so a failure waits as well.
      if "$0" renew; then sleep 43200; else sleep 3600; fi
    done
    ;;
  use)
    only manual
    lock
    name=$(basename "${2:-}")
    if [ "$storage/$name" != "${2:-}" ] || [ "$name" = current ] \
      || [ ! -r "$2/tls.crt" ] || [ ! -r "$2/tls.key" ]; then
      echo "error: there is no new certificate" >&2
      exit 2
    fi
    activate "$2" || exit 1
    ;;
  reset)
    only manual
    if [ ! -r /certs/tls.crt ] || [ ! -r /certs/tls.key ]; then
      echo "error: put tls.crt and tls.key into the folder certs first" >&2
      exit 1
    fi
    lock
    previous=$(readlink "$storage/current" || true)
    rm -f "$storage/current"
    if works; then
      if [ -n "$previous" ]; then rm -r "$previous"; fi
      echo "certificate: the files in the folder certs are in use"
    else
      echo "error: Nginx does not accept these files, going back" >&2
      if [ -n "$previous" ]; then use "$previous"; fi
      works || true
      exit 1
    fi
    ;;
  prepare)
    only manual
    mkdir -p "$storage"
    temporary() {
      if [ -e /certs/tls.crt ]; then return; fi
      candidate=$(cyphrnex-server certificate --temporary)
      if [ -n "$candidate" ]; then use "$candidate"; fi
    }
    temporary
    configure
    # A damaged certificate must not lock everybody out of the place to replace it.
    previous=$(readlink "$storage/current" || true)
    if [ -n "$previous" ] && ! nginx -t -q -c "$config"; then
      echo "error: Nginx does not accept the certificate in $previous, trying without" >&2
      rm "$storage/current"
      temporary
      configure
      if ! nginx -t -q -c "$config"; then
        # Something else is wrong.
        use "$previous"
        configure
      fi
      exit
    fi
    find "$storage" -mindepth 1 -maxdepth 1 -type d ! -path "${previous:-none}" \
      -exec rm -r {} + || echo "warning: an old certificate could not be deleted" >&2
    if [ -e /certs/tls.crt ] && [ -n "$previous" ] && [ ! -e "$previous/temporary" ]; then
      echo "certificate: the one from the administration counts, not the files in the folder" \
        "certs. \`certificates reset\` changes that"
    fi
    ;;
  *)
    echo "usage: certificates renew [--force] | schedule | use <directory> | reset | prepare | configure" >&2
    exit 2
    ;;
esac
