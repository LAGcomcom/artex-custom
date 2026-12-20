-- Campaign layer, part 8: protocol evidence.
--
-- traffic_evidence_snapshots is HTTP-only by construction (url/method/status/
-- req_head/resp_head). An SMB session, an LDAP bind, a Kerberos ticket request,
-- a MySQL login or a WinRM shell produce no HTTP exchange, so a finding that
-- rests on one could only cite a fact -- and a fact is a claim, not evidence.
--
-- This table is the protocol-shaped sibling: one row per captured exchange, with
-- the tool that produced it, the exact command, and the transcript. The
-- transcript may carry credentials (a bind password, a session key), so it is
-- sealed at rest like every other secret column (db/secrets.go), and transcript_hash
-- is the SHA-256 of the plaintext so the same capture is one row.
--
-- finding_protocol_bindings mirrors finding_traffic_bindings: role and position,
-- so a report can order its evidence and say which exchange proves which claim.
CREATE TABLE IF NOT EXISTS task_protocol_evidence (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    proto            TEXT NOT NULL CHECK (proto IN (
                       'tcp','udp','smb','ldap','kerberos','dns','ssh','rdp','winrm',
                       'mssql','mysql','postgres','redis','ftp','smtp','snmp','other')),
    host             TEXT NOT NULL DEFAULT '',
    port             INT NOT NULL DEFAULT 0,
    tool             TEXT NOT NULL DEFAULT '',
    command          TEXT NOT NULL DEFAULT '',
    transcript       TEXT NOT NULL DEFAULT '',
    transcript_hash  TEXT NOT NULL DEFAULT '',
    exit_code        INT,
    captured_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    evidence_node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    notes            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_protocol_evidence_task ON task_protocol_evidence(task_id, proto);
CREATE INDEX IF NOT EXISTS idx_protocol_evidence_host ON task_protocol_evidence(task_id, host);
-- The same capture recorded twice is one row: the sealed transcript has a random
-- nonce and cannot be the uniqueness key, so its plaintext digest is.
CREATE UNIQUE INDEX IF NOT EXISTS protocol_evidence_task_hash_uidx
    ON task_protocol_evidence(task_id, transcript_hash);

CREATE TABLE IF NOT EXISTS finding_protocol_bindings (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id BIGINT NOT NULL REFERENCES task_protocol_evidence(id) ON DELETE CASCADE,
    role        TEXT NOT NULL DEFAULT 'supporting',
    note        TEXT NOT NULL DEFAULT '',
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_protocol_order ON finding_protocol_bindings(finding_id, position, id);
