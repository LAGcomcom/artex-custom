-- Campaign layer, part 5: pivots.
--
-- A pivot is how the engagement reaches a network it was not given directly:
-- through a SOCKS proxy on a compromised host, an SSH tunnel, a route pushed by
-- a VPN, or the session itself when the tooling can chain it. The attack state
-- graph records that a pivot exists; this table records how to use it, so a later
-- round does not have to rediscover the tunnel.
--
-- proxy may carry userinfo (socks5://user:pass@host:port), so it is sealed at
-- rest like every other credential-bearing column (db/secrets.go).
CREATE TABLE IF NOT EXISTS task_pivots (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    from_host        TEXT NOT NULL,
    to_cidr          TEXT NOT NULL,
    method           TEXT NOT NULL DEFAULT 'socks'
                     CHECK (method IN ('socks','ssh','vpn','route','proxy','session')),
    proxy            TEXT NOT NULL DEFAULT '',
    via_session_id   BIGINT REFERENCES task_sessions(id) ON DELETE SET NULL,
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','stale','closed')),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, from_host, to_cidr, method)
);
CREATE INDEX IF NOT EXISTS idx_task_pivots_task ON task_pivots(task_id, status);
DROP TRIGGER IF EXISTS trg_task_pivots_upd ON task_pivots;
CREATE TRIGGER trg_task_pivots_upd BEFORE UPDATE ON task_pivots
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
