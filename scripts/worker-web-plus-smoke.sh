#!/bin/sh
# Functional smoke test for the worker-web-plus overlay. Run inside the image:
#   docker run --rm --entrypoint sh artex-worker-web-plus:local /scripts/worker-web-plus-smoke.sh
set -eu
/scripts/worker-skill-smoke.sh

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

for cmd in gau commix sstimap phpggc ysoserial java php; do
  need_cmd "$cmd"
done

for p in /opt/commix/commix.py /opt/sstimap/sstimap.py /opt/ysoserial/ysoserial.jar /opt/phpggc; do
  need_read "$p"
done

if command -v gau >/dev/null 2>&1; then
  gau --version >/dev/null 2>&1 || { echo "UNEXPECTED: gau --version failed" >&2; fail=$((fail + 1)); }
fi
if command -v commix >/dev/null 2>&1; then
  commix --help >/dev/null 2>&1 || { echo "UNEXPECTED: commix --help failed" >&2; fail=$((fail + 1)); }
fi
if command -v sstimap >/dev/null 2>&1; then
  sstimap --help >/dev/null 2>&1 || { echo "UNEXPECTED: sstimap --help failed" >&2; fail=$((fail + 1)); }
fi

if [ "$fail" -gt 0 ]; then
  echo "worker web-plus smoke: $fail problem(s)" >&2
  exit 1
fi
echo "worker web-plus smoke: ok"
