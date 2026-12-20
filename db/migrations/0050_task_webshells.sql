-- Campaign layer, part 7: webshell ledger.
--
-- A web foothold is not a protocol session: it has a URL, a password, a shell
-- type (antsword/behinder/godzilla/...), and a liveness question. Before this
-- table that record lived in the chat transcript: a worker dropped a shell and
-- the next run could not find it again.
--
-- The password is a secret column and is sealed at rest like every other one
-- (db/secrets.go); it is redacted in the read API until ?reveal=1, mirroring
-- loot and pivots.
CREATE TABLE IF NOT EXISTS task_webshells (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    url           TEXT NOT NULL,
    shell_type    TEXT NOT NULL DEFAULT 'antsword' CHECK (shell_type IN (
                    'antsword','behinder','godzilla','webshell','custom')),
    password      TEXT NOT NULL DEFAULT '',
    key           TEXT NOT NULL DEFAULT '',
    param_name    TEXT NOT NULL DEFAULT '',
    host          TEXT NOT NULL DEFAULT '',
    privilege     TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'untested' CHECK (status IN ('alive','dead','untested')),
    last_checked_at TIMESTAMPTZ,
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, url, shell_type)
);
CREATE INDEX IF NOT EXISTS idx_task_webshells_task ON task_webshells(task_id, status);
DROP TRIGGER IF EXISTS trg_task_webshells_upd ON task_webshells;
CREATE TRIGGER trg_task_webshells_upd BEFORE UPDATE ON task_webshells
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
