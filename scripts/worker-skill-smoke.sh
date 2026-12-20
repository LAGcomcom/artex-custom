#!/bin/sh
# Functional smoke test for the worker image. Run inside the image:
#   docker run --rm --entrypoint sh artex-worker-web:local /scripts/worker-skill-smoke.sh
# It checks OUTPUT, not just command -v: a stock nmap or a nuclei without its
# template tree must fail here exactly as the runtime capability probe would.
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

for cmd in bash sh curl wget git python3 jq openssl nc ncat nmap nikto whatweb wafw00f            sqlmap dalfox sshpass ssh proxychains4 httpx nuclei ffuf subfinder katana dnsx naabu            tmux file perl dig unzip; do
  need_cmd "$cmd"
done

# nmap must be the ARTEX task-proxy wrapper, not stock nmap.
if command -v nmap >/dev/null 2>&1; then
  if ! nmap --version 2>&1 | grep -q "ARTEX task-proxy"; then
    echo "UNEXPECTED: nmap is not the ARTEX task-proxy wrapper" >&2
    fail=$((fail + 1))
  fi
fi

# Functional checks for the tools the skills actually invoke.
for spec in "nuclei -version" "sqlmap --version" "ffuf -V" "httpx -version" \
            "subfinder -version" "katana -version" "dalfox --version" \
            "whatweb --version" "nikto -Version" "dnsx -version" "naabu -version"; do
  set -- $spec
  if command -v "$1" >/dev/null 2>&1; then
    if ! "$@" >/dev/null 2>&1; then
      echo "UNEXPECTED: '$spec' failed" >&2
      fail=$((fail + 1))
    fi
  fi
done
if command -v wafw00f >/dev/null 2>&1; then
  if ! wafw00f -h 2>&1 | grep -qi "wafw00f"; then
    echo "UNEXPECTED: wafw00f -h did not print its usage" >&2
    fail=$((fail + 1))
  fi
fi
if command -v nuclei >/dev/null 2>&1; then
  need_read /opt/nuclei-templates
fi

# Skill scripts and wordlists the router expects.
need_read /app/skills/api-recon/scripts/harvest_static.py
need_read /app/skills/api-recon/wordlists/api.txt
need_read /app/skills/js-reverse/scripts/js-automation
need_read /opt/wordlists/api.txt

# proxychains4 must work with a workspace config (the root filesystem is read-only).
if command -v proxychains4 >/dev/null 2>&1; then
  PCONF="${WORKSPACE:-/workspace}/.artex-smoke-proxychains.conf"
  if printf 'strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\n' > "$PCONF" 2>/dev/null \
     && [ -r "$PCONF" ] && proxychains4 -f "$PCONF" -q /bin/true >/dev/null 2>&1; then
    rm -f "$PCONF"
  else
    echo "UNEXPECTED: proxychains4 cannot use a writable workspace config" >&2
    fail=$((fail + 1))
  fi
fi

if [ "$fail" -gt 0 ]; then
  echo "worker skill smoke: $fail problem(s)" >&2
  exit 1
fi
echo "worker skill smoke: ok"
