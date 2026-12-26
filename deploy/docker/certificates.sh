#!/bin/sh
# Certificates from Let's Encrypt or another authority with ACME. See docs/operations/docker.md.
#
#   certificates renew [--force]   get a certificate if one is due, and use it
#   certificates schedule          do that twice a day. Started by the container
#   certificates configure         write the configuration of Nginx for the current state
set -eu
umask 077

storage=/data/tls
config=/tmp/nginx.conf

configure() {
  # Without a certificate, Nginx only answers the authority.
  mode=acme-setup
  if [ -e "$storage/current/tls.crt" ]; then mode=acme; fi
  cp "/etc/cyphrnex/$mode.conf" "$config.new" && mv "$config.new" "$config"
}

# The link changes in one step, so there is never half a certificate.
use() {
  ln -sfn "$1" "$storage/next" && mv -T "$storage/next" "$storage/current"
}

works() {
  configure || return 1
  nginx -t -q -c "$config" && nginx -s reload -c "$config" || return 1
  # Nginx needs a moment for replacing its processes.
  for _ in 1 2 3 4 5; do
    sleep 1
    # Only Nginx: trouble of the database says nothing about a certificate.
    if entrypoint health-proxy; then return 0; fi
  done
  return 1
}

# `set -e` has no effect in here, because of how it is called.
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
      ! -path "$1" ! -path "${previous:-$1}" -exec rm -r {} +
    echo "certificate: a new one is in use"
    return 0
  fi
  echo "error: Nginx does not accept the new certificate, going back" >&2
  if [ -n "$previous" ]; then use "$previous"; else rm "$storage/current"; fi
  works || true
  rm -r "$1"
  return 1
}

renew() {
  mkdir -p "$storage"
  # Two at the same time would undo each other.
  exec 9> "$storage/lock"
  flock -n 9 || { echo "error: another renewal is running" >&2; return 1; }
  # Stays if anything goes wrong. Administrators see it in the web vault.
  : > "$storage/failed"
  candidate=$(cyphrnex-server certificate "$@") || return 1
  if [ -n "$candidate" ]; then activate "$candidate" || return 1; fi
  rm "$storage/failed"
}

case "${1:-}" in
  configure) configure ;;
  renew)
    shift
    renew "$@"
    ;;
  schedule)
    while true; do
      # Authorities limit failures for each hour, so a failure waits as well.
      if "$0" renew; then sleep 43200; else sleep 3600; fi
    done
    ;;
  *)
    echo "usage: certificates renew [--force] | schedule | configure" >&2
    exit 2
    ;;
esac
