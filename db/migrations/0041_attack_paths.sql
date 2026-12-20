-- Campaign layer, part 2: persisted attack paths.
--
-- A path is a campaign hypothesis expressed as ordered steps: objective first,
-- then the preconditions each step needs and the effects it should produce. The
-- planner reads it every round, so a multi-step chain survives planner sessions,
-- restarts and worker turnover (the previous TodoWrite list did not).
--
-- Steps are intentionally simple strings: "entity:<key>" means the attack state
-- must already own that entity; "finding:<vulnclass>" means a confirmed finding
-- of that class must exist. Effects use the same entity-key language.
CREATE TABLE IF NOT EXISTS task_attack_paths (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    goal_id     BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,
    objective   TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','achieved','abandoned')),
    priority    INT NOT NULL DEFAULT 0,
    created_by  TEXT NOT NULL DEFAULT 'planner' CHECK (created_by IN ('planner','operator')),
    confidence  TEXT NOT NULL DEFAULT 'inferred' CHECK (confidence IN ('observed','inferred')),
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attack_paths_task ON task_attack_paths(task_id, status, priority DESC);

CREATE TABLE IF NOT EXISTS task_attack_steps (
    id               BIGSERIAL PRIMARY KEY,
    path_id          BIGINT NOT NULL REFERENCES task_attack_paths(id) ON DELETE CASCADE,
    seq              INT NOT NULL,
    title            TEXT NOT NULL,
    action           TEXT NOT NULL,
    preconditions    JSONB NOT NULL DEFAULT '[]',
    effects          JSONB NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','ready','running','done','failed','skipped')),
    intent_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes            TEXT NOT NULL DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (path_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_attack_steps_path ON task_attack_steps(path_id, seq);
