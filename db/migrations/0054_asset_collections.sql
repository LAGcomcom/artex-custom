-- Asset collections (explicit asset membership produced by the FOFA sync) and
-- task_scope kind='collection'. schema.sql already carries the same idempotent
-- DDL on every startup; this migration records the version for existing DBs.
CREATE TABLE IF NOT EXISTS asset_collections (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    nkey       TEXT NOT NULL UNIQUE,
    query      TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT 'fofa',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_asset_collections_upd ON asset_collections;
CREATE TRIGGER trg_asset_collections_upd BEFORE UPDATE ON asset_collections
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS asset_collection_members (
    collection_id BIGINT NOT NULL REFERENCES asset_collections(id) ON DELETE CASCADE,
    asset_id      BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    added_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (collection_id, asset_id)
);
CREATE INDEX IF NOT EXISTS idx_collection_members_asset ON asset_collection_members(asset_id);

ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS collection_id BIGINT REFERENCES asset_collections(id) ON DELETE CASCADE;
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_kind_check;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_kind_check
    CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword','app','collection'));
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_scope_collection ON task_scope(task_id, collection_id) WHERE kind = 'collection';
CREATE INDEX IF NOT EXISTS idx_ts_collection ON task_scope(collection_id) WHERE kind = 'collection';
