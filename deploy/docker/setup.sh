#!/bin/sh
# Creates .env with random secrets. Never overwrites an existing file.
set -eu
cd "$(dirname "$0")"
umask 077
random() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
code=$(random 12)
set -C
printf 'POSTGRES_PASSWORD=%s\nCYPHRNEX_REGISTRATION_CODE=%s\n' "$(random 32)" "$code" > .env
echo "Created deploy/docker/.env. Registration code: $code"
