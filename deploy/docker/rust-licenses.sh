#!/bin/sh
# Prints the license texts of all downloaded crates. Includes a few that are only
# needed for building, which does no harm.
set -eu
echo "Third-party Rust crates. The Rust standard library is available under MIT or Apache-2.0."
for crate in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/*/; do
  printf '\n==== %s: %s\n' "$(basename "$crate")" \
    "$(sed -n 's/^license = "\(.*\)"$/\1/p' "$crate/Cargo.toml" | head -n 1)"
  find "$crate" -maxdepth 1 -type f \
    \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort \
    | while read -r file; do
      echo
      cat "$file"
    done
done
