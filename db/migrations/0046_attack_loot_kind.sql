-- Campaign layer, part 7: loot joins the attack state graph.
--
-- 0042 gave loot its own table, but "what do we own" is answered by the third
-- graph. A hash we cannot authenticate with yet is still held material, and the
-- planner must see it beside sessions and privileges instead of only inside a
-- fact. So the entity kind gains 'loot', keyed "loot:<task_loot.id>" and linked
-- by loot_id exactly the way a credential entity links credential_id.
--
-- The inline CHECK from 0040 is unnamed in the DDL, so PostgreSQL named it
-- task_attack_entities_kind_check; it is dropped and recreated under an explicit
-- name so a later change has a stable target.
ALTER TABLE task_attack_entities ADD COLUMN IF NOT EXISTS loot_id BIGINT REFERENCES task_loot(id) ON DELETE SET NULL;

ALTER TABLE task_attack_entities DROP CONSTRAINT IF EXISTS task_attack_entities_kind_check;
ALTER TABLE task_attack_entities DROP CONSTRAINT IF EXISTS ck_attack_entity_kind;
ALTER TABLE task_attack_entities ADD CONSTRAINT ck_attack_entity_kind CHECK (kind IN (
    'host','service','identity','credential','session','privilege','pivot','cloud_role','loot'));

ALTER TABLE task_attack_entities DROP CONSTRAINT IF EXISTS ck_attack_entity_credential;
ALTER TABLE task_attack_entities ADD CONSTRAINT ck_attack_entity_credential
    CHECK (kind <> 'credential' OR credential_id IS NOT NULL);
ALTER TABLE task_attack_entities DROP CONSTRAINT IF EXISTS ck_attack_entity_loot;
ALTER TABLE task_attack_entities ADD CONSTRAINT ck_attack_entity_loot
    CHECK (kind <> 'loot' OR loot_id IS NOT NULL);

CREATE INDEX IF NOT EXISTS idx_attack_entities_loot ON task_attack_entities(loot_id) WHERE loot_id IS NOT NULL;
