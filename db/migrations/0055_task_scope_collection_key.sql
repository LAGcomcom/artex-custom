-- Rebuild the task_scope dedup key so a task can hold more than one
-- kind='collection' row. The v2 key listed only domain/net/company_id/value,
-- all empty for a collection row (which stores only collection_id), so the
-- second collection of one task collided on uq_task_scope_v2 and the whole
-- task-creation transaction rolled back. Archive restore hit the same key with
-- ON CONFLICT DO NOTHING and silently dropped the extra rows.
--
-- The partial index uq_task_scope_collection stays: it is the same guarantee
-- narrowed to one kind, so an older binary running during an upgrade still
-- dedups collection rows.
DROP INDEX IF EXISTS uq_task_scope_v2;
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_v2 ON task_scope(
    task_id, kind,
    COALESCE(domain,''), COALESCE(net::text,''),
    COALESCE(company_id,0), COALESCE(value,''),
    COALESCE(collection_id,0));
