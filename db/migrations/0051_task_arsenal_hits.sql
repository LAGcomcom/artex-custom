-- Campaign layer, part 8: arsenal hits.
--
-- The payload shelf (package arsenal) says what usually works on a stack; this
-- table says what actually worked here. Without it every run starts from the
-- generic pack again, and the one fact worth keeping — "the .php.jpg bypass
-- landed on this uploader" — dies with the transcript.
--
-- The payload is stored as text: it is the exact string that worked, including
-- the target's own path, and a template with placeholders is not the same
-- object. It is not a secret column; a payload that carries a password is the
-- operator's own material and is redacted nowhere else either.
CREATE TABLE IF NOT EXISTS task_arsenal_hits (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    arsenal_id    TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    stack         TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    payload       TEXT NOT NULL DEFAULT '',
    result        TEXT NOT NULL DEFAULT 'unknown' CHECK (result IN ('worked','failed','unknown')),
    evidence      TEXT NOT NULL DEFAULT '',
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, arsenal_id, target)
);
CREATE INDEX IF NOT EXISTS idx_task_arsenal_hits_task ON task_arsenal_hits(task_id, result);
DROP TRIGGER IF EXISTS trg_task_arsenal_hits_upd ON task_arsenal_hits;
CREATE TRIGGER trg_task_arsenal_hits_upd BEFORE UPDATE ON task_arsenal_hits
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
