CREATE TABLE IF NOT EXISTS gc_lineage_processes (
    id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    parent_pid INTEGER,
    started_at INTEGER NOT NULL,
    executable TEXT,
    command_line TEXT,
    cwd TEXT,
    task_id TEXT,
    workspace_id TEXT REFERENCES gc_workspaces(id),
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (pid, started_at)
);

CREATE INDEX IF NOT EXISTS idx_gc_lineage_processes_task
    ON gc_lineage_processes (task_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_gc_lineage_processes_parent
    ON gc_lineage_processes (parent_pid, last_seen);

CREATE TABLE IF NOT EXISTS gc_lineage_files (
    id TEXT PRIMARY KEY,
    canonical_path TEXT NOT NULL UNIQUE,
    display_path TEXT NOT NULL,
    file_id TEXT,
    current_sha256 TEXT,
    current_size INTEGER,
    workspace_id TEXT REFERENCES gc_workspaces(id),
    task_id TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    deleted_at INTEGER,
    last_operation TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_lineage_files_sha256
    ON gc_lineage_files (current_sha256, last_seen);
CREATE INDEX IF NOT EXISTS idx_gc_lineage_files_task
    ON gc_lineage_files (task_id, last_seen);

CREATE TABLE IF NOT EXISTS gc_lineage_contents (
    id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (sha256, size)
);

CREATE INDEX IF NOT EXISTS idx_gc_lineage_contents_sha256
    ON gc_lineage_contents (sha256);

CREATE TABLE IF NOT EXISTS gc_lineage_events (
    id TEXT PRIMARY KEY,
    operation TEXT NOT NULL,
    canonical_path TEXT,
    related_path TEXT,
    file_id TEXT,
    sha256 TEXT,
    size INTEGER,
    previous_sha256 TEXT,
    process_id TEXT REFERENCES gc_lineage_processes(id),
    workspace_id TEXT REFERENCES gc_workspaces(id),
    task_id TEXT,
    source TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    observed_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_gc_lineage_events_path
    ON gc_lineage_events (canonical_path, observed_at);
CREATE INDEX IF NOT EXISTS idx_gc_lineage_events_task
    ON gc_lineage_events (task_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_gc_lineage_events_process
    ON gc_lineage_events (process_id, observed_at);

CREATE TABLE IF NOT EXISTS gc_lineage_edges (
    id TEXT PRIMARY KEY,
    from_kind TEXT NOT NULL,
    from_id TEXT NOT NULL,
    to_kind TEXT NOT NULL,
    to_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    process_id TEXT REFERENCES gc_lineage_processes(id),
    event_id TEXT REFERENCES gc_lineage_events(id),
    confidence REAL NOT NULL DEFAULT 1.0,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    UNIQUE (from_kind, from_id, to_kind, to_id, relation, process_id)
);

CREATE INDEX IF NOT EXISTS idx_gc_lineage_edges_from
    ON gc_lineage_edges (from_kind, from_id, created_at);
CREATE INDEX IF NOT EXISTS idx_gc_lineage_edges_to
    ON gc_lineage_edges (to_kind, to_id, created_at);
