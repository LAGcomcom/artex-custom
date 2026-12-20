-- Web-only engagement layer, part 1: named HTTP identities.
--
-- The Web attack primitives (http_request / authz_diff / param_probe) are
-- stateless: every authenticated call has to carry the full Cookie/Authorization
-- material inline. That makes an authenticated test expensive to repeat and a
-- two-identity differential awkward, and it loses the session the moment a run
-- context rolls over.
--
-- task_http_identities is a named, task-scoped set of headers + cookies ("anon",
-- "user_a", "admin") that those tools can reference by name. The material is one
-- sealed JSON blob ({"headers":{...},"cookies":{...}}), so a stolen cookie or
-- bearer token is encrypted at rest like every other secret column (db/secrets.go).
CREATE TABLE IF NOT EXISTS task_http_identities (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    base_url   TEXT NOT NULL DEFAULT '',
    material   TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'agent',
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, name)
);
CREATE INDEX IF NOT EXISTS idx_http_identities_task ON task_http_identities(task_id);
