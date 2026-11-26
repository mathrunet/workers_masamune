#!/usr/bin/env bash
# Keeps every workers-rs crate on one revision of the mathrunet/workers-rs fork.
#
#   scripts/workers-rs-fork.sh check [--allow-path]
#       Fails unless every `worker`, `worker-sys`, `worker-macros`, and `worker-codegen`
#       package in Cargo.lock comes from the fork's `main` branch at a single revision.
#       `--allow-path` accepts local path sources while testing against a working tree
#       of the fork.
#
#   scripts/workers-rs-fork.sh cli
#       Installs worker-build from the fork at the revision pinned in Cargo.lock,
#       so the build tool always matches the libraries the worker is built with.
#
# Run it from the directory that holds Cargo.lock. This script is maintained in
# cloudflare_masamune and copied into worker workspaces.
set -euo pipefail

FORK_SOURCE="git+https://github.com/mathrunet/workers-rs?branch=main#"
FORK_URL="https://github.com/mathrunet/workers-rs"
LOCK="${WORKERS_RS_FORK_LOCK:-Cargo.lock}"

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

[[ -f "$LOCK" ]] || { echo "error: $LOCK not found (run from the workspace root)" >&2; exit 1; }

# Prints "name<TAB>version<TAB>source" for every workers-rs package in the lock.
workers_rs_packages() {
  python3 -I - "$LOCK" <<'PY'
import sys, tomllib
FORK_CRATES = {"worker", "worker-sys", "worker-macros", "worker-codegen"}
with open(sys.argv[1], "rb") as f:
    lock = tomllib.load(f)
for p in lock.get("package", []):
    name = p["name"]
    if name in FORK_CRATES:
        print(f'{name}\t{p["version"]}\t{p.get("source", "")}')
PY
}

cmd_check() {
  local allow_path=0
  [[ "${1:-}" == "--allow-path" ]] && allow_path=1
  local revs="" bad=0 count=0 packages
  packages=$(workers_rs_packages) || return 1
  [[ -n "$packages" ]] || { echo "error: no workers-rs packages in lock" >&2; exit 1; }
  while IFS=$'\t' read -r name version source; do
    count=$((count + 1))
    if [[ -z "$source" ]]; then
      if [[ $allow_path -eq 1 ]]; then
        continue
      fi
      echo "path source: $name $version (use --allow-path while testing a local fork)" >&2
      bad=1
    elif [[ "$source" == "$FORK_SOURCE"* ]]; then
      revs+="${source#"$FORK_SOURCE"}"$'\n'
    else
      echo "not from the fork: $name $version ($source)" >&2
      echo "  add it to [patch.crates-io] with the fork source, or raise the version requirement" >&2
      bad=1
    fi
  done <<< "$packages"

  local unique
  unique=$(printf '%s' "$revs" | sort -u | sed '/^$/d')
  if [[ $(printf '%s\n' "$unique" | sed '/^$/d' | wc -l) -gt 1 ]]; then
    echo "workers-rs crates come from more than one fork revision:" >&2
    printf '  %s\n' $unique >&2
    bad=1
  fi
  if [[ $bad -ne 0 ]]; then
    exit 1
  fi
  echo "ok: $count workers-rs packages, fork revision ${unique:-<path>}"
}

cmd_cli() {
  local rev
  rev=$(workers_rs_packages | awk -F'\t' '$1 == "worker" { print $3 }' | head -1)
  if [[ "$rev" != "$FORK_SOURCE"* ]]; then
    echo "error: worker is not locked to the fork (source: ${rev:-path})." >&2
    echo "  for a local fork tree run: cargo install --path <fork>/worker-build --locked" >&2
    exit 1
  fi
  rev="${rev#"$FORK_SOURCE"}"
  echo "installing worker-build from $FORK_URL @ $rev"
  cargo install --git "$FORK_URL" --rev "$rev" worker-build --locked
}

case "${1:-}" in
  check) shift; cmd_check "$@" ;;
  cli) cmd_cli ;;
  *) usage ;;
esac
