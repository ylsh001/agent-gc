CREATE TABLE IF NOT EXISTS gc_path_sweeps (
    id TEXT PRIMARY KEY,
    root_path TEXT NOT NULL,
    mode TEXT NOT NULL,
    state TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    cutoff_at INTEGER NOT NULL,
    entry_type TEXT NOT NULL,
    depth INTEGER NOT NULL,
    plan_digest TEXT NOT NULL,
    candidate_paths_json TEXT NOT NULL,
    candidate_count INTEGER NOT NULL DEFAULT 0,
    candidate_bytes INTEGER NOT NULL DEFAULT 0,
    deleted_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    applied_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_gc_path_sweeps_state
    ON gc_path_sweeps (state, created_at);
