#!/bin/sh
# Encrypted backups of the database and the server secret. See docs/operations/backup.md.
#
# A backup is one age-encrypted stream: a line with the format, a line with the server
# secret, then a database dump. Nothing is ever written to disk unencrypted. Only the
# public key is known here, so nobody can open the backups with access to this server.
set -eu
set -o pipefail
umask 077

directory=/backups
secret_file=${CYPHRNEX_SECRET_FILE:-/data/server.secret}
format=cyphrnex-backup-1
suffix=.age

fail() {
  echo "error: $*" >&2
  exit 1
}

# Keeps the password out of the arguments, which every process on the host can see.
separate_password() {
  rest=${CYPHRNEX_DATABASE_URL#*://}
  database=$CYPHRNEX_DATABASE_URL
  login=${rest%%@*}
  case "$rest" in
    *:*@*)
      database="${CYPHRNEX_DATABASE_URL%%://*}://${login%%:*}@${rest#*@}"
      # Special characters are percent-encoded in the address.
      PGPASSWORD=$(printf '%b' "$(printf '%s' "${login#*:}" | sed 's/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')")
      export PGPASSWORD
      ;;
  esac
}

list() {
  # Names contain the time, so they sort by age.
  find "$directory" -maxdepth 1 -name "cyphrnex-*$suffix" | sort
}

create() {
  # Two at the same time would remove the unfinished file and the marker of the other.
  exec 9> "$directory/lock"
  flock -n 9 || fail "another backup is running"
  # Stays until the end if anything goes wrong. Administrators see it in the web vault.
  : > "$directory/failed"
  recipient=${CYPHRNEX_BACKUP_RECIPIENT:-}
  [ -n "$recipient" ] || fail "CYPHRNEX_BACKUP_RECIPIENT is not set, backups are always encrypted"
  keep=${CYPHRNEX_BACKUP_KEEP:-14}
  case "$keep" in '' | 0* | *[!0-9]*) fail "CYPHRNEX_BACKUP_KEEP must be a number above 0" ;; esac
  name=cyphrnex-$(date -u +%Y%m%dT%H%M%SZ)$suffix
  # Left over from an interrupted attempt.
  find "$directory" -maxdepth 1 -type f -name 'cyphrnex-*.partial' -delete
  # The secret is checked first: a file that misses it would be useless.
  secret=$(base64 "$secret_file" | tr -d '\n')
  [ -n "$secret" ] || fail "$secret_file is empty"
  separate_password
  {
    printf '%s\n%s\n' "$format" "$secret"
    pg_dump --format=custom --no-owner --no-privileges "$database"
  } | age --encrypt --recipient "$recipient" --output "$directory/$name.partial"
  sync "$directory/$name.partial"
  mv "$directory/$name.partial" "$directory/$name"
  # Finds damaged copies without the private key.
  (cd "$directory" && sha256sum "$name" > "$name.sha256")
  rm "${directory:?}/failed"
  # Old backups go only after the new one is complete.
  list | head -n "-$keep" | while read -r old; do rm -f "${old:?}" "${old:?}.sha256"; done
  echo "created $name"
}

# Reads the private key from the standard input and opens the backup $1.
unlock() {
  case "${1:-}" in
    '' | */*) fail "name a file from the list" ;;
  esac
  file=$directory/$1
  [ -r "$file" ] || fail "$1 does not exist"
  work=$(mktemp -d)
  trap 'rm -f "${work:?}/key" "${work:?}/secret"; rmdir "${work:?}"' EXIT
  # People keep the whole output of age-keygen, with notes that age does not accept, and
  # sometimes with line endings of Windows.
  tr -d '\r' | grep -o 'AGE-[0-9A-Z-]*' > "$work/key" || fail "the input contains no private key"
}

# Splits the stream: writes the secret to a file in memory and the dump to the output.
open() {
  age --decrypt --identity "$work/key" "$file" | {
    # `read` takes single bytes from a pipe, so the dump stays untouched.
    read -r found && [ "$found" = "$format" ] || fail "this is not a backup of Cyphrnex"
    read -r secret
    printf '%s' "$secret" | base64 -d > "$work/secret"
    cat
  }
}

verify() {
  unlock "$@"
  # Reads everything: age checks every part, pg_restore the content of the dump.
  open | pg_restore --file=/dev/null
  [ -s "$work/secret" ] || fail "the server secret is missing"
  echo "$1 is complete and can be opened with this key"
}

restore() {
  [ ! -e "$secret_file" ] || fail "this installation is in use, restore into a new one"
  separate_password
  tables=$(psql --no-psqlrc --tuples-only --no-align --command \
    "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'" "$database")
  [ "$tables" = 0 ] || fail "the database is not empty, restore into a new installation"
  verify "$@"
  open | pg_restore --exit-on-error --single-transaction --no-owner --no-privileges \
    --dbname="$database"
  # Somebody may have ended them after the backup, because they were stolen.
  psql --no-psqlrc --quiet --set ON_ERROR_STOP=1 --command "DELETE FROM sessions" "$database"
  # Last, because it marks the installation as in use.
  cat "$work/secret" > "$secret_file.partial"
  mv "$secret_file.partial" "$secret_file"
  echo "restored $1, start the server now"
}

# Creates a backup whenever the newest one is too old. Survives restarts.
schedule() {
  hours=${CYPHRNEX_BACKUP_HOURS:-24}
  case "$hours" in '' | 0* | *[!0-9]*) fail "CYPHRNEX_BACKUP_HOURS must be a number above 0" ;; esac
  # A new installation has neither its secret nor its tables before that.
  until wget -q -O /dev/null http://127.0.0.1:8081/api/health/ready; do sleep 1; done
  while true; do
    if [ -z "$(find "$directory" -maxdepth 1 -name "cyphrnex-*$suffix" -mmin "-$((hours * 60))")" ]; then
      # In a new shell, because `set -e` has no effect inside a condition.
      "$0" create || echo "error: the scheduled backup failed, trying again in 10 minutes" >&2
    fi
    sleep 600
  done
}

command=${1:-}
[ $# -eq 0 ] || shift
case "$command" in
  create) create ;;
  list) list | sed 's|.*/||' ;;
  verify) verify "$@" ;;
  restore) restore "$@" ;;
  schedule) schedule ;;
  *) fail "usage: backup create | list | verify <file> | restore <file>" ;;
esac
