-- Campaign layer, part 3: loot.
--
-- task_credentials records *test accounts* the engagement may log in with: a
-- domain, a username and a password. Real engagements also collect material that
-- is not an account: NTLM hashes, Kerberos tickets, SSH keys, certificates,
-- captured cookies and tokens, API keys. Stuffing those into task_credentials
-- would either invent a password or lose the material.
--
-- So loot is its own table. The value is sealed at rest with the same secret box
-- as task_credentials.password (db/secrets.go), and value_hash is the SHA-256 of
-- the plaintext so the same material collected twice collapses onto one row
-- instead of piling up (a sealed value carries a random nonce, so it cannot be
-- the uniqueness key).
--
-- Loot is task-scoped: one engagement's hash never leaks into another's.
CREATE TABLE IF NOT EXISTS task_loot (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN (
                       'password','ntlm','netntlm','sha1','sha512','kerberos_ticket',
                       'ssh_key','certificate','cookie','token','api_key','other')),
    host             TEXT NOT NULL DEFAULT '',
    domain           TEXT NOT NULL DEFAULT '',
    username         TEXT NOT NULL DEFAULT '',
    value            TEXT NOT NULL DEFAULT '',
    value_hash       TEXT NOT NULL DEFAULT '',
    source           TEXT NOT NULL DEFAULT 'agent' CHECK (source IN ('user','agent')),
    usable_for       TEXT NOT NULL DEFAULT '',
    note             TEXT NOT NULL DEFAULT '',
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, host, domain, username, value_hash)
);
CREATE INDEX IF NOT EXISTS idx_task_loot_task ON task_loot(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_task_loot_host ON task_loot(task_id, host) WHERE host <> '';
DROP TRIGGER IF EXISTS trg_task_loot_upd ON task_loot;
CREATE TRIGGER trg_task_loot_upd BEFORE UPDATE ON task_loot
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
