ALTER TABLE gc_path_sweeps ADD COLUMN model_gate INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_gc_path_sweeps_model_gate
    ON gc_path_sweeps (model_gate, state);
