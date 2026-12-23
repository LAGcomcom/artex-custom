#!/bin/sh
# Functional smoke test for the browser-capable worker overlay. Run inside the
# image:
#   docker run --rm --entrypoint sh artex-worker-web-browser:local /scripts/worker-web-browser-smoke.sh
set -eu

fail=0
need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "MISSING command: $1" >&2
    fail=$((fail + 1))
  fi
}
need_read() {
  if [ ! -r "$1" ]; then
    echo "MISSING readable path: $1" >&2
    fail=$((fail + 1))
  fi
}

for cmd in node npm npx playwright-cli; do
  need_cmd "$cmd"
done

if command -v playwright-cli >/dev/null 2>&1; then
  playwright-cli --help >/dev/null 2>&1 || { echo "UNEXPECTED: playwright-cli --help failed" >&2; fail=$((fail + 1)); }
fi

if command -v node >/dev/null 2>&1; then
  node --version >/dev/null 2>&1 || { echo "UNEXPECTED: node --version failed" >&2; fail=$((fail + 1)); }
fi

need_read /opt/playwright

if [ "$fail" -gt 0 ]; then
  echo "worker web-browser smoke: $fail problem(s)" >&2
  exit 1
fi
echo "worker web-browser smoke: ok"
