# ARTEX architecture (code-level companion)

The README's [Architecture](https://github.com/BaaRai/ARTEX#architecture) section has the
component diagram and the 10,000-foot view. This document records the code-level map,
the execution flow and the trust boundaries that are easy to miss when reading the
packages in isolation.

## 1. The two graphs

ARTEX keeps two linked graphs, both in PostgreSQL (`db/schema.sql`):

| Graph | Answers | Main tables | Code |
| --- | --- | --- | --- |
| **Asset graph** | *What exists?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Exploration graph** | *What was tried, with what result and why?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |
| **Phase spine** | *Which stage is this task in, and what blocks leaving it?* | `task_phases` | `db/phases.go`, `agent/phase.go`, `agent/phase_tools.go` |
| **Campaign layer** | *What do we own right now, and what can we do with it?* | `task_attack_entities`, `task_attack_edges`, `task_attack_paths`, `task_attack_steps`, `task_loot`, `task_sessions`, `task_pivots`, `task_authz_matrix`, `task_protocol_evidence` | `db/attackstate.go`, `db/attackpaths.go`, `db/task_loot.go`, `db/task_sessions.go`, `db/task_pivots.go`, `db/task_authz.go`, `db/protocol_evidence.go` |

The campaign layer is task-scoped and deliberately separate from the other two: the
asset graph describes the world, the exploration graph describes the attempt, and this
one describes the foothold. It is three things in one place —

- **Attack state** (`task_attack_entities` / `task_attack_edges`): hosts, services,
  identities, credentials, sessions, privileges, pivots, cloud roles and loot as keys,
  with the edges that make them a graph. A credential entity stores only the
  `task_credentials.id`; a loot entity only the `task_loot.id`.
- **Attack paths** (`task_attack_paths` / `task_attack_steps`): a campaign hypothesis as
  ordered steps with preconditions and effects (`entity:<key>`, `finding:<vulnclass>`),
  persisted so a chain survives planner sessions, restarts and worker turnover.
- **Execution detail** (`task_loot`, `task_sessions`, `task_pivots`,
  `task_authz_matrix`, `task_protocol_evidence`): the material itself, the foothold
  bound to a `shell_open` PTY, the proxy URL that reaches the next network, the
  identity × object access-control matrix, and the non-HTTP captures a finding can cite.

The phase spine is orthogonal to all three graphs and much smaller: six rows per task
(`recon → surface → vuln → exploit → post → report`), one active at a time, moved only
by the `phase_control` tool (planner and main agent; never a worker). A gate per phase
reads cheap counts (assets, findings, campaign state) and returns what is missing; the
planner can force past it only with a recorded reason, and every transition writes a
fact node. `add_intent` stamps the current phase on each intent and refuses an intent
for another phase, so the queue cannot drift ahead of the stage.

Skill routing: `agent/skillmeta.go` reads optional `phase`/`applies_to`/`requires_tools`
frontmatter from each SKILL.md; `agent/skillrouter.go` ranks the visible skills for the
intent about to run (BM25 + phase/kind/technology boosts) and injects the top match's
instructions into the worker's system tail, so a skill is used without the model having
to remember to open the Skill tool.

The tools are `state_query`/`state_update`, `create_attack_path`/`list_attack_paths`/
`update_attack_step`/`update_attack_path`, `loot_add`/`loot_list`,
`session_add`/`session_list`/`session_update`, `pivot_add`/`pivot_list`,
`authz_matrix_record`/`authz_matrix`, `evidence_record`/`evidence_list`/`evidence_bind`,
plus `campaign_ingest` (deterministic parsers for netexec, sqlmap, hashcat potfiles,
certipy and BloodHound exports). Loot values, pivot proxies and evidence transcripts are
sealed at rest with the same AES-256-GCM secret columns as credentials.

Anchors tie a finding to the assets that justify it (`db/finding_assets.go`). Traffic
snapshots are archived separately and referenced from findings
(`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`).

`db.Open` executes the idempotent `schema.sql` on every startup, then applies pending
numbered migrations from `db/migrations/*.sql`, recording name + SHA-256 in
`schema_migrations`. A published migration is never edited; fix forward with a new one.

## 2. Package map

| Package | Responsibility | Notes |
| --- | --- | --- |
| `cmd/artex` | Process entry point | Flags (`-addr`, `-data`, `-proxy`), startup config snapshot, signal handling, graceful drain |
| `config` | Resolve config file + env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact`. Env wins over file |
| `db` | All persistence | `DB`, `Manager`-independent stores; AES-256-GCM secret columns in `secrets.go` |
| `agent` | LLM roles and tools | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` in `tools.go`; tool catalog in `toolcatalog.go` |
| `server` | HTTP API + orchestration | `net/http` mux (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster |
| `traffic` | Recording proxy | MITM proxy built on `go-mitmproxy`, replay, rewrite rules, body archive |
| `evidence` | Evidence store | Persisted request/response snapshots used by findings |
| `intercept` | Approval gate | Judge, argv grammar, target gate, pins, risk scoring (a `PreToolUse` hook) |
| `guard` | Hook wiring | Binds `intercept` decisions into Norma's hook registry; `NewTargetOnly` for planner/mainagent |
| `egress` | Noise governor | Per-host token bucket, jitter, concurrency caps, 429/503 backoff; default profile is strict passthrough |
| `llmpool` / `llmrec` | Provider pool / recorder | Rotation, health, usage + raw wire capture |
| `mcphttp` | MCP client | HTTP/SSE transport for configured MCP servers |
| `notify` | Outbound notifications | Email, webhook, Telegram, Slack, Microsoft Teams, Feishu, DingTalk, WeCom with masking and SSRF guards |
| `arsenal` | Payload shelf | Embedded payload templates and getshell chains, matched on the stack a target shows; steps that carry a `probe` are executed by `chain_run`, the rest stay a judgement call |
| `report` | Deliverables | Markdown, CSV and JSON rendering of findings; the same report as HTML, Word and PDF (the PDF embeds a host Unicode font subsetted to the glyphs used, derives its contents page from the laid-out headings, and draws a risk-score chart from the confirmed findings) |
| `sidequestion` | Operator Q&A | Asks a human mid-run and suspends intent until answered |
| `skills/` | Skill definitions | One `SKILL.md` per subdirectory, loaded from `SkillDir()` |

The frontend lives in `web/` (Next.js 16, React 19) and is embedded into the Go
binary via `server/webui_embed.go` when built with `-tags embedui`.

## 3. End-to-end flow: goal → finding with evidence

1. **Task creation.** `server.createTask` → `Manager.CreateTaskWithOptions` writes the
   task, its scope and seed goals, and creates the exploration graph (`db/tasks.go`).
2. **Loop start.** `Engine.Run` (`server/engine.go`) starts a planner loop and N worker
   goroutines under a task-scoped context. Nothing needs an LLM to be configured for the
   loops to exist; they idle until one is.
3. **Decomposition.** The `goals` role writes goals and operation constraints through
   `set_goals` / `set_constraints` (`agent/toolcatalog.go`, `agent/tools.go`).
4. **Planning.** `Planner.Plan` (`agent/planner.go`) reads the route, queries the asset
   graph, judges goals and emits intents (`addOneIntent`). Every intent is an
   exploration node, so it is auditable like any other activity.
5. **Execution.** `Worker.Execute` (`agent/worker.go`) claims an intent, runs tools with
   the guard hooks attached and writes observed facts back to the exploration graph.
6. **Tools and traffic.** Shell and HTTP/WebFetch calls go through the recording proxy
   and the egress governor. Platform-owned HTTP clients use `intercept.PinnedDialer`
   and `intercept.RedirectCheck`, so a redirect or a direct retry is re-checked at
   dial time. When a call's traffic goes through a proxy, the gate checks its pins by
   name only: the proxy makes the outbound connection, so no IP binding can be claimed.
   This is decided per check, never stored on the pin: a connection the platform opens
   itself (`PinnedDialer`: the target fingerprint, asset enrichment, an http tool without
   a proxy) always goes to the addresses it compared, whatever proxy is set.
7. **Findings.** `addFinding` (`agent/tools.go`) records severity, class, confidence and
   asset references; `db/findings.go` dedups and keeps the status workflow. Evidence is
   linked to captured traffic (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Completion.** `prove_goal` marks a goal met; the last met goal completes the task.
   `goal_met` is deliberately unbound by default because it bypasses per-goal proof.

### Traffic retention

Recorded exchanges can outgrow the disk; bound finding evidence cannot. The
`traffic_retention_days` setting (System → Settings, `0` = keep forever, the default)
drives an hourly server-side sweep and an on-demand
`POST /api/traffic/retention/run` ("Prune now"). The sweep calls
`traffic.DeleteOlderThan(cutoff)` (`server/traffic_retention.go`), which reuses the
staged host-tree deletion, blob GC and incremental index reclamation of the manual
deletes. Evidence snapshots live in the evidence store and are untouched, so findings
keep their receipts after the raw capture is gone.

## 4. Execution control

- **Per-task context:** pause/cancel/kill attach a named cause via
  `context.WithCancelCause` so the activity trace records who initiated a stop.
- **Per-intent control:** the UI can pause/cancel one intent; `steerBox` queues a
  planner course-correction that the worker's `PreToolUse` hook drains before the next
  tool call, re-planning without killing the run.
- **Delete barrier:** `Engine.BeginDelete` makes installing the barrier atomic with
  registering an in-flight operation; after it returns, no new task-owned writes are
  admitted and the task context is cancelled once existing writers drain.
- **Quiet mode:** an unchanged open-goal fingerprint suppresses redundant planning
  rounds while work is still in flight.

## 5. Trust boundaries

| Boundary | Implementation |
| --- | --- |
| Tool output → model | Norma's untrusted-output boundary: nonce-tagged markers around tool results. On by default; `ARTEX_UNTRUSTED_BOUNDARY=0` disables it. See `agent/untrusted_boundary.go` |
| Command → host | Allow rules match one Bash simple command with the exact prefix: a pipeline, redirection, wrapper (`env`, `sudo`, `xargs`, `find -exec`, a shell `-c`), substitution or expansion does not inherit an allow. Deny and ask rules also inspect every simple command inside wrappers, lists and pipelines. `ArgvPrefixOf` derives the human-readable prefix |
| URL → network | Target gate + `PinnedDialer` + `RedirectCheck`: scope decisions are re-made against a fresh DNS lookup at dial time, and a client that dials the target itself connects only to the addresses it compared; traffic that goes through a proxy is checked by name only |
| Secrets → disk/log | `db/secrets.go` seals API keys, proxy credentials, MCP env, task credentials, loot values, pivot proxies, protocol-evidence transcripts and captured auth headers with AES-256-GCM, nonce per value, AAD `table.column`. JWT keys live in `KeyDir()`, never in the browsable data dir. The boot snapshot logs only `config.Redact(dsn)` |
| Approval → audit | Every decision records the approver, source and decision. For decisions made in the panel or through the API, the approver is the user name of the request's principal (`requestPrincipal` in `server/principal.go`). The chat bridge records the chat app and the user's id in it. Turbo decisions record `turbo` as the deciding actor and no approver; history is queryable through `/api/intercept/history` and `/api/intercept/history/{id}` (with `/execution` for the audit detail). `/api/tasks/{id}/intercept-rules` manages rules, not history |

## 6. Decisions

- **ADR-001 — Nonce-tagged untrusted output.** Tool output is framed with a per-run
  nonce rather than trusting the model to distinguish instructions from data.
- **ADR-002 — Pin at dial time.** A URL decision is not enough: DNS can change between
  the hook and the connection, so the dialer re-resolves and connects only to compared
  addresses.
- **ADR-003 — AES-GCM with per-column AAD.** Sealed values are bound to their table and
  column (and settings to their key), so a ciphertext cannot be moved to another field.

## 7. Where to look next

- `docs/OPS.md` for startup, configuration precedence, backup and key rotation.
- `docs/vulnerability-traffic-evidence.md` for how a finding keeps its receipts.
- `docs/traffic-rewrite-rules.md` for the rewrite engine.
- `scripts/verify.sh` to reproduce the CI checks locally.
