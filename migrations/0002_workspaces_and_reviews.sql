CREATE TABLE IF NOT EXISTS gc_workspaces (
    id TEXT PRIMARY KEY,
    task_id TEXT,
    owner_id TEXT NOT NULL,
    project_id TEXT,
    root_path TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active',
    created_at INTEGER NOT NULL,
    last_scan_at INTEGER,
    expires_at INTEGER,
    revision INTEGER NOT NULL DEFAULT 1,
    UNIQUE (task_id, root_path)
);

CREATE INDEX IF NOT EXISTS idx_gc_workspaces_state ON gc_workspaces (state, expires_at);

ALTER TABLE gc_objects ADD COLUMN workspace_id TEXT REFERENCES gc_workspaces(id);
ALTER TABLE gc_objects ADD COLUMN source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_gc_objects_source_path
    ON gc_objects (workspace_id, source_path, state);

CREATE TABLE IF NOT EXISTS gc_file_observations (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES gc_workspaces(id),
    path TEXT NOT NULL,
    operation TEXT NOT NULL,
    process_id TEXT,
    observed_at INTEGER NOT NULL,
    captured_object_id TEXT REFERENCES gc_objects(id),
    state TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_observations_workspace
    ON gc_file_observations (workspace_id, observed_at);

CREATE TABLE IF NOT EXISTS gc_ai_reviews (
    id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL REFERENCES gc_objects(id),
    model TEXT NOT NULL,
    action TEXT NOT NULL,
    confidence REAL NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_ai_reviews_object
    ON gc_ai_reviews (object_id, created_at);
