CREATE TABLE IF NOT EXISTS gc_objects (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    source_task_id TEXT,
    source_attempt_id INTEGER,
    source_delegation_id TEXT,
    owner_id TEXT NOT NULL,
    project_id TEXT,
    scope TEXT NOT NULL,
    state TEXT NOT NULL,
    retention_class TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mime TEXT NOT NULL,
    storage_ref TEXT,
    manifest_ref TEXT,
    legal_hold INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_gc_objects_expiry
    ON gc_objects (state, legal_hold, expires_at);

CREATE TABLE IF NOT EXISTS gc_refs (
    object_id TEXT NOT NULL REFERENCES gc_objects(id) ON DELETE CASCADE,
    ref_type TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (object_id, ref_type, ref_id)
);

CREATE INDEX IF NOT EXISTS idx_gc_refs_object ON gc_refs (object_id);

CREATE TABLE IF NOT EXISTS gc_promotions (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES gc_objects(id),
    target TEXT NOT NULL,
    scope TEXT NOT NULL,
    project_id TEXT,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    state TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    approved_by TEXT,
    idempotency_key TEXT NOT NULL,
    expected_object_revision INTEGER NOT NULL,
    tool_ref TEXT,
    error TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    UNIQUE (actor_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_gc_promotions_object ON gc_promotions (object_id);

CREATE TABLE IF NOT EXISTS gc_sweeps (
    id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    state TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    plan_digest TEXT NOT NULL,
    candidate_ids_json TEXT NOT NULL,
    deleted_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    applied_at INTEGER
);

CREATE TABLE IF NOT EXISTS gc_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    object_id TEXT,
    promotion_id TEXT,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_events_created ON gc_events (id);
