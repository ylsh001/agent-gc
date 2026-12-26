CREATE TABLE IF NOT EXISTS gc_ai_actions (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES gc_objects(id),
    model TEXT NOT NULL,
    action TEXT NOT NULL,
    confidence REAL NOT NULL,
    risk TEXT NOT NULL,
    reason TEXT NOT NULL,
    archive_retention TEXT,
    organization_name TEXT,
    organization_retention TEXT,
    promotion_json TEXT,
    policy_version TEXT NOT NULL,
    state TEXT NOT NULL,
    expected_object_revision INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL,
    error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    applied_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1,
    UNIQUE (object_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_gc_ai_actions_state
    ON gc_ai_actions (state, created_at);

CREATE INDEX IF NOT EXISTS idx_gc_ai_actions_object
    ON gc_ai_actions (object_id, created_at);
