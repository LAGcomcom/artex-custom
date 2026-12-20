-- Campaign layer, part 4: sessions.
--
-- A session is a live foothold the engagement holds: an SSH shell, an SMB
-- connection with a valid credential, an LDAP bind, a database login, a WinRM
-- remote shell. The attack state graph can already name a session entity, but an
-- entity key alone cannot be executed against: it carries no protocol, no port,
-- no credential binding and no handle on the worker's PTY.
--
-- This table is that handle. shell_session_id names the tmux session inside the
-- task's worker container (agent/sandbox_shell.go); the metadata beside it says
-- what the session is for, so the next worker turn can reuse it instead of
-- re-authenticating. Status is a lifecycle, not a delete: a closed session stays
-- for the record.
CREATE TABLE IF NOT EXISTS task_sessions (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    proto            TEXT NOT NULL CHECK (proto IN (
                       'ssh','smb','winrm','rdp','ldap','mssql','mysql','postgres',
                       'redis','vnc','http','shell')),
    host             TEXT NOT NULL,
    port             INT NOT NULL DEFAULT 0,
    identity         TEXT NOT NULL DEFAULT '',
    credential_id    BIGINT REFERENCES task_credentials(id) ON DELETE SET NULL,
    loot_id          BIGINT REFERENCES task_loot(id) ON DELETE SET NULL,
    shell_session_id TEXT NOT NULL DEFAULT '',
    privilege        TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','lost')),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, proto, host, port, identity)
);
CREATE INDEX IF NOT EXISTS idx_task_sessions_task ON task_sessions(task_id, status);
CREATE INDEX IF NOT EXISTS idx_task_sessions_host ON task_sessions(task_id, host);
DROP TRIGGER IF EXISTS trg_task_sessions_upd ON task_sessions;
CREATE TRIGGER trg_task_sessions_upd BEFORE UPDATE ON task_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
