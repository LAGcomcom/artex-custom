-- Campaign layer, part 6: the authorization matrix.
--
-- authz_diff answers "do two identities get different responses" once, in one
-- worker turn. A BOLA/BFLA report needs the whole matrix: identity x method x
-- object, with the verdict, so a later round can see which cells are still
-- untested and which differ. Keeping it only in a fact means every round re-tests
-- the same cells and the report cannot state coverage.
--
-- verdict is deliberately coarse: allowed / denied / different / unknown. "different"
-- is a lead, not a finding; the finding stays a finding node.
CREATE TABLE IF NOT EXISTS task_authz_matrix (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    identity          TEXT NOT NULL,
    method            TEXT NOT NULL DEFAULT 'GET',
    url               TEXT NOT NULL,
    status            INT NOT NULL DEFAULT 0,
    verdict           TEXT NOT NULL DEFAULT 'unknown'
                      CHECK (verdict IN ('allowed','denied','different','unknown')),
    baseline_identity TEXT NOT NULL DEFAULT '',
    object_owner      TEXT NOT NULL DEFAULT '',
    finding_node_id   BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    evidence_node_id  BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes             TEXT NOT NULL DEFAULT '',
    observed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, identity, method, url)
);
CREATE INDEX IF NOT EXISTS idx_task_authz_task ON task_authz_matrix(task_id, url);
CREATE INDEX IF NOT EXISTS idx_task_authz_verdict ON task_authz_matrix(task_id, verdict);
