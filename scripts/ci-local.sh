#!/usr/bin/env bash
# Local mirror of .github/workflows/ci.yml.
# Usage: bash scripts/ci-local.sh [--install]
set -euo pipefail

cd "$(dirname "$0")/.."

INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=1 ;;
    *) echo "unknown flag: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

if [ "$INSTALL" -eq 1 ] || [ ! -d node_modules ]; then
  step "Install dependencies (npm ci)"
  npm ci
else
  echo "node_modules present; skipping npm ci (use --install to force)"
fi

step "Build"
npm run build

# `npm test` is plain `vitest` (watch mode); CI=true makes it run once.
step "Tests"
CI=true npm test

printf '\n\033[1;32mLocal CI passed.\033[0m\n'
