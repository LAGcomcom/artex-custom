-- Campaign layer, part 1: the task's attack state (the third graph).
--
-- The asset graph answers "what exists", the exploration graph answers "what did
-- we try / learn", and this graph answers "what do we own right now": hosts,
-- services, identities, credentials, sessions, privileges and pivots. It is
-- task-scoped (an engagement owns its own footholds), never global like assets.
--
-- Secrets never live here. A credential entity stores only the task_credentials
-- id plus non-secret metadata (type/username/domain/privilege); the password stays
-- in task_credentials (encrypted at rest, masked by the API).
CREATE TABLE IF NOT EXISTS task_attack_entities (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind             TEXT NOT NULL CHECK (kind IN (
                       'host','service','identity','credential','session','privilege','pivot','cloud_role')),
    entity_key       TEXT NOT NULL,
    label            TEXT NOT NULL DEFAULT '',
    asset_id         BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    credential_id    BIGINT REFERENCES task_credentials(id) ON DELETE SET NULL,
    props            JSONB NOT NULL DEFAULT '{}',
    confidence       TEXT NOT NULL DEFAULT 'observed'
                     CHECK (confidence IN ('observed','inferred')),
    -- The fact node that established this entity. An observed entity without
    -- evidence is downgraded to inferred by the writer, never silently trusted.
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, entity_key),
    CONSTRAINT ck_attack_entity_credential CHECK (kind <> 'credential' OR credential_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_attack_entities_task  ON task_attack_entities(task_id, kind);
CREATE INDEX IF NOT EXISTS idx_attack_entities_asset ON task_attack_entities(asset_id) WHERE asset_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_attack_entities_upd ON task_attack_entities;
CREATE TRIGGER trg_attack_entities_upd BEFORE UPDATE ON task_attack_entities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Attack edges are the relationships that make the state usable for planning:
-- a credential "authenticates_as" an identity, an identity "has_session" on a
-- host, a host "pivots_to" a network, and so on. Endpoints are entity ids, so a
-- rename of the key is a write-time concern, not a graph-wide rewrite.
CREATE TABLE IF NOT EXISTS task_attack_edges (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_id           BIGINT NOT NULL REFERENCES task_attack_entities(id) ON DELETE CASCADE,
    dst_id           BIGINT NOT NULL REFERENCES task_attack_entities(id) ON DELETE CASCADE,
    rel              TEXT NOT NULL CHECK (rel IN (
                       'runs_on','has_service','authenticates_as','has_session',
                       'holds_privilege','pivots_to','member_of','trusts',
                       'reachable_from','exploits')),
    props            JSONB NOT NULL DEFAULT '{}',
    confidence       TEXT NOT NULL DEFAULT 'observed'
                     CHECK (confidence IN ('observed','inferred')),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, src_id, rel, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_attack_edges_src ON task_attack_edges(task_id, src_id);
CREATE INDEX IF NOT EXISTS idx_attack_edges_dst ON task_attack_edges(task_id, dst_id);
DROP TRIGGER IF EXISTS trg_attack_edges_upd ON task_attack_edges;
CREATE TRIGGER trg_attack_edges_upd BEFORE UPDATE ON task_attack_edges
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
