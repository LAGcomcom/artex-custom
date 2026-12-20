-- Planner plan scratchpad, persisted per exploration.
--
-- The planner runs one fresh session per wake-up; the TodoStore is the only
-- state it carries between rounds. Keeping it in memory meant a panel restart,
-- a pause/resume, or an engine rebuild silently dropped the plan's remaining
-- steps: the next round re-derived them or repeated work. One row per
-- exploration holds the whole list, replaced atomically by each TodoWrite.
CREATE TABLE IF NOT EXISTS task_plan_todos (
    exploration_id BIGINT PRIMARY KEY REFERENCES explorations(id) ON DELETE CASCADE,
    items          JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
