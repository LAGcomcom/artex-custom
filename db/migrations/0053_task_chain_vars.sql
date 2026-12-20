-- Values chain_run needs to carry from one call to the next.
--
-- A chain is resumed by the model: step 3 needs the path step 2 discovered, or
-- the account the operator typed once. Until this table those values lived only
-- inside a single chain_run call, so every later call (a resume, a second host,
-- a new planner round) re-asked for them or silently lost what a probe had just
-- learned. One row per variable keeps the chain resumable and records where the
-- value came from. Passwords never land here: they stay sealed in
-- task_credentials.
CREATE TABLE IF NOT EXISTS task_chain_vars (
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    chain_id   TEXT NOT NULL,
    target     TEXT NOT NULL,
    name       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL DEFAULT 'agent',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, chain_id, target, name)
);
