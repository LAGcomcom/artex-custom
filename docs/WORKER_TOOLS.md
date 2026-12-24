# Worker image ↔ skill capability map (web application testing)

This deployment tests **web applications**. The shipped tree under `skills/`
contains **26 packs**: the web/`api-*` classes, `api-recon`, `nuclei-scan`,
`js-reverse`, `java-auth-audit`, `pivot-tunnel`, `finding-evidence`,
`playwright-cli`, `scopesentry` and `ai-app-security`. The AD, Kubernetes,
Android/.NET/firmware, IoT/OT, SATCOM and phishing packs are not in this tree;
their old visibility rows were removed from the DB seed (see
`db.builtinSkillVisibility`).

## The runtime capability model is the source of truth

There is **no static command table** any more. The runner probes the configured
worker image in a one-shot, no-network, read-only container and returns
`WorkerCapabilities`:

- `Commands`: `command -v` **plus** a functional check. In particular `nmap`
  only counts when `nmap --version`/`--help` prints `ARTEX task-proxy`; stock
  nmap is reported missing. `nuclei` requires `nuclei -version` to work and
  `/opt/nuclei-templates` to be readable. `sqlmap`, `ffuf`, `httpx`,
  `subfinder`, `katana`, `dnsx`, `naabu`, `dalfox`, `whatweb`, `wafw00f`,
  `nikto` and `node` each run their version/usage command.
- `Paths`: readable skill scripts, wordlists and template directories
  (`/app/skills/api-recon/scripts/harvest_static.py`,
  `/app/skills/api-recon/wordlists/api.txt`, `/app/skills/js-reverse/scripts/js-automation`,
  `/opt/wordlists/api.txt`, `/opt/nuclei-templates`, …).
- `Env`: whether `WORDLISTS_DIR`, `FFUF_WORDLISTS_DIR`,
  `NUCLEI_TEMPLATES_DIR`, `DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD`,
  `NUCLEI_DISABLE_UPDATE_CHECK` are set.
- `NativeTools` / `MCPs`: filled by the panel from the tools/MCP servers an
  agent actually has, not guessed from the image.

The probe result is cached by **image digest**; a new digest is probed again.
A failed probe returns `Known=false`, and every skill/preflight check then
filters conservatively instead of allowing an unverified tool.

`ARTEX_WORKER_COMMANDS` remains a test/deployment override:

| Value | Meaning |
|---|---|
| unset | use the probe result |
| empty string | explicitly **no** commands (filters every `requires_commands` skill; it no longer disables filtering) |
| comma list | explicit override for tests/injection; differences from the probe are logged |

## Skills and their declared requirements

The router and the Skill tool share one evaluator (`agent.EvaluateSkill`).
Requirements are checked against the same capability snapshot; a skill that
fails is hidden from the router, omitted from the Skill listing, and refused by
the Skill tool **before** any instructions are injected.

| Skill | Requirements |
|---|---|
| nuclei-scan | `requires_commands: [nuclei]`, `requires_paths: [/opt/nuclei-templates]` |
| api-recon | `requires_commands: [python3]`, `requires_paths: [harvest_static.py, wordlists/api.txt]`; `depth` mode adds `node`/`npm` and `runtime_harvest.js` (not installed by default — the body explains the browser/coverage fallback) |
| js-reverse | `requires_commands: [python3]`, `requires_paths: [js-automation]`; Node is only needed for the exact step that runs generated JS |
| java-auth-audit | source mode: `python3`, `curl`; `jar` mode additionally `requires_mcps: [java-decompile-mcp]` (preflight reports the missing MCP before decompiling) |
| pivot-tunnel | `requires_commands: [ssh, sshpass, proxychains4]`, `requires_paths: [/workspace]`; proxychains config is written to `$PWD/.artex-proxychains.conf` (never `/etc`) |
| web-* / api-security | only real mainline commands; `ffuf`, `nuclei`, `httpx`, `sqlmap`, `wafw00f` are optional accelerators with an explicit curl/python fallback in the body |

## Discovery gate evidence

`record_coverage` does not accept a hand-written `wordlist_run` object. The
worker must first call the `wordlist_run` tool, which reads a real wordlist,
issues real requests, and writes a JSONL artifact plus a manifest under the
task workspace. The coverage handler verifies the cited `run_id`/`artifact_path`
against that manifest: task/worker ownership, entry count, output line count,
wordlist SHA-256, target host and timestamps. If the worker has no readable
wordlist, record a `needs_follow_up` capability gap; do not invent a run.

## The two deployment facts

- **Official image** `ghcr.io/baarai/artex-worker:0.7.1`: probe reports `nuclei`,
  `ffuf`, `httpx`, `sqlmap`, `nikto`, `whatweb`, `wafw00f`, `dalfox`,
  `subfinder`, `katana`, `dnsx`, `naabu` missing and `nmap` as stock (no
  ARTEX wrapper); `/app/skills` and `/opt/wordlists` are absent. On this image
  nuclei-scan/api-recon/pivot-tunnel are hidden by both the router and the Skill
  tool. This is the safe baseline, not a broken deployment.
- **Deployed overlay** `Dockerfile.worker-web` → `artex-worker-web:local`
  (selected by `ARTEX_WORKER_IMAGE`): copies the panel's static binaries,
  sqlmap tree and nuclei templates, apt-installs whatweb/wafw00f/wget and the
  helpers, downloads pinned dnsx/naabu/nikto, shadows nmap with the ARTEX
  wrapper, and copies `wordlists/` → `/opt/wordlists` and `skills/` →
  `/app/skills`. On this image the same skills become available only when the
  probe actually sees their files and commands.

`Dockerfile.worker` is the full-build variant. It now includes the same
capability set (including `wget`) and copies `scripts/worker-skill-smoke.sh`
to `/scripts/`; `Dockerfile.worker-web` is the image this deployment actually
builds and pins through the runner.

## Smoke test

`scripts/worker-skill-smoke.sh` is a **functional** test, not a `command -v`
list: it checks the ARTEX nmap marker, `nuclei -version` plus the template
tree, sqlmap/ffuf/httpx/subfinder/katana/dnsx/naabu/dalfox/whatweb/nikto
version output, the skill script/wordlist paths, and a writable workspace
proxychains config under a read-only root filesystem. It is copied into both
worker images at `/scripts/worker-skill-smoke.sh`:

```sh
docker run --rm --read-only \
  --tmpfs /tmp:rw,uid=10001,gid=10001,mode=1777 \
  --tmpfs /home/exec:rw,uid=10001,gid=10001,mode=0755 \
  --tmpfs /workspace:rw,uid=10001,gid=10001,mode=0770 \
  --entrypoint sh artex-worker-web:local /scripts/worker-skill-smoke.sh
```

The official 0.7.1 image is expected to FAIL this smoke test; that is the
capability boundary the probe and the two-layer skill gate enforce.

## worker-web-plus overlay

`Dockerfile.worker-web-plus` keeps the normal `worker-web` toolchain and adds
the binaries used by the heavy exploit wrappers:

- `gau` — historical URL collection for `url_history`.
- `commix` — command-injection validation.
- `sstimap` — SSTI validation.
- `ysoserial` and `phpggc` — Java/PHP payload generation.

Build it on the Docker host and select it with:

```sh
docker build -f Dockerfile.worker-web-plus -t artex-worker-web-plus:local .
# ARTEX_WORKER_IMAGE=artex-worker-web-plus:local
```

The image's smoke test is `/scripts/worker-web-plus-smoke.sh`; it runs the
normal worker smoke first, then checks the four heavy tool entry points and
their payload/script paths. The tools remain worker-scoped: the panel never
executes them against a target directly.

## worker-web-browser overlay

`Dockerfile.worker-web-browser` adds Node, `@playwright/cli`, Playwright and
Chromium to the official worker image. It is optional because Chromium is the
largest part of the image; select it only for tasks that need a real browser:

```sh
docker build -f Dockerfile.worker-web-browser -t artex-worker-web-browser:local .
# ARTEX_WORKER_IMAGE=artex-worker-web-browser:local
```

The image's smoke test is `/scripts/worker-web-browser-smoke.sh`. `chain_run`
browser probes now fail closed in `ARTEX_SANDBOX=required` if this image (or
another image carrying `playwright-cli`) is not selected, instead of silently
running Chromium on the panel host.

### Combined web-plus + browser overlay

Because the runner selects one worker image per deployment, `Dockerfile.worker-web-plus-browser`
layers the browser runtime on top of `artex-worker-web-plus:local`. Build the
plus image first and then the combined image:

```sh
docker build -f Dockerfile.worker-web-plus -t artex-worker-web-plus:local .
docker build -f Dockerfile.worker-web-plus-browser -t artex-worker-web-plus-browser:local .
# ARTEX_WORKER_IMAGE=artex-worker-web-plus-browser:local
```

This keeps the five heavy tools and `playwright-cli` available to the same
worker, which avoids choosing between `web-deserialization` and browser probes.

## Native Web tools (no extra worker binary)

These tools run in the panel process and share the recording proxy, target gate,
named identities and evidence path:

- `param_discover` — Arjun-style baseline/chunk/confirm hidden-parameter discovery.
- `jwt_forge` — local alg=none/weak-secret/claim-forging helper after `jwt_inspect`.
- `graphql_audit` — introspection, GraphiQL, GET mutation, suggestions, tracing and alias checks.
- `oauth_probe` — redirect_uri, state and PKCE checks against one authorize endpoint.
