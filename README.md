# agent-gc

`agent-gc` is a standalone Rust lifecycle engine for resources created during AI tasks. The current
release exposes the engine through HTTP while the target product is a distributable CLI binary with
TOML configuration, workspace watch mode, and a local Tool Center. The persisted migration plan is
in [docs/cli-binary-plan.md](docs/cli-binary-plan.md).
It keeps temporary artifacts safe, produces auditable cleanup plans, and promotes approved tool
candidates into a local immutable tool catalogue. The service is intentionally independent from
Agent Center while its HTTP contracts stabilize.

## Scope

The first release handles task reports, logs, caches, files, Skill bundles, MCP bundles, CLI
bundles, and generic tool bundles. It stores metadata in SQLite and content in a local SHA-256
content-addressed store. Credentials, chat messages, and business snapshots are never persisted.

Cleanup uses a plan/apply flow. Objects with active references, legal holds, or promoted state are
protected. Promotion always creates an approval record. Approval publishes a local `agent-gc://`
tool reference. A future adapter will publish the same immutable version through the Agent Center
`tools` module without changing the lifecycle records.

Workspace capture is explicit and bounded. Register a task workspace, scan it recursively, or
submit a precise path observation from a runner when a child process creates a file. External
directories can be registered as additional workspaces after they pass the allowed-root check.
The model receives bounded object metadata and proposes a typed lifecycle action. The service
persists the proposal, rechecks all safety facts at apply time, and records the result. The model
never receives file contents or unrestricted filesystem access.

Lineage tracking adds a persisted file/content graph and process call-chain evidence. Snapshot and
watch scans discover files created outside the original runner workspace, while runners can report
exact `read`, `write`, `copy`, `import`, `include`, `derive`, and process metadata events. This
combination reduces missed files without pretending that a portable Rust process can observe every
OS-level file read. Native audit integrations can feed the same event protocol when exact read
coverage is required.

## Run

```powershell
$env:AGENT_GC_WORKSPACE = "$PWD/data/agent-gc"
$env:AGENT_GC_BIND = "127.0.0.1:18086"
cargo run -- serve
```

Running `agent-gc` without a subcommand prints help and does not open a listener. The explicit
`serve` command starts the HTTP compatibility adapter.

Configuration:

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_GC_BIND` | `127.0.0.1:18086` | Listen address |
| `AGENT_GC_WORKSPACE` | `./data/agent-gc` | Database and blob store root |
| `AGENT_GC_DATABASE_URL` | SQLite file in workspace | Override database URL |
| `AGENT_GC_MAX_OBJECT_BYTES` | `134217728` | Maximum inline object size |
| `AGENT_GC_ALLOWED_ROOTS` | empty | Semicolon-separated roots allowed for workspace capture |
| `AGENT_GC_WATCH_INTERVAL_MS` | `10000` | Periodic workspace scan interval, set to `0` to disable |
| `AGENT_GC_MODEL_BASE_URL` | empty | OpenAI-compatible model base URL |
| `AGENT_GC_MODEL_API_KEY` | empty | Model API key, supplied only through the process environment |
| `AGENT_GC_MODEL_NAME` | `gpt-6.3-astra` | Model used by reviews and lifecycle action proposals |
| `AGENT_GC_MODEL_TIMEOUT_MS` | `60000` | Model request timeout |
| `AGENT_GC_AI_AUTO_PROMOTE` | `false` | Allow a low-risk, high-confidence model action to approve a tool promotion automatically |
| `RUST_LOG` | `agent_gc=info,tower_http=info` | Log filter |

The TOML `[lineage]` section configures roots for continuous reconciliation, file and byte bounds,
and the watch interval. It is independent from the workspace capture limits and can monitor more
than one root. Managed storage and sensitive filenames remain excluded.

## CLI

The standalone binary is the primary integration surface. The HTTP server remains available through
`serve` for compatibility. Create a starter TOML file, inspect the resolved settings, and initialize
the local SQLite and content store with these commands:

```powershell
cargo run -- init --path .agent-gc/config.toml
cargo run -- --config .agent-gc/config.toml config show
cargo run -- --config .agent-gc/config.toml doctor
```

The same commands work with a released `agent-gc` binary instead of `cargo run --`. Workspace
capture is bounded and explicit. `scan` performs one recursive capture and `watch` keeps a
registered workspace reconciled until Ctrl+C. Structured output is available with `--json`.

```powershell
agent-gc --config .agent-gc/config.toml --json workspace scan --root $PWD
agent-gc --config .agent-gc/config.toml workspace watch --root $PWD
agent-gc --config .agent-gc/config.toml --json workspace status
agent-gc --config .agent-gc/config.toml --json artifact list --state retained
agent-gc --config .agent-gc/config.toml --json lineage scan --root $PWD --task-id task-123
agent-gc --config .agent-gc/config.toml lineage watch --root $PWD
agent-gc --config .agent-gc/config.toml --json lineage record --input .\lineage-event.json
agent-gc --config .agent-gc/config.toml --json lineage graph --path $PWD\build\output.json
agent-gc --config .agent-gc/config.toml --json lineage events --task-id task-123
```

Runner event example:

```json
{
  "operation": "read",
  "path": "/work/input.json",
  "task_id": "task-123",
  "source": "runner",
  "process": {
    "pid": 1234,
    "parent_pid": 1000,
    "started_at": 1760000000,
    "executable": "python",
    "command_line": "python build.py",
    "cwd": "/work"
  }
}
```

Events are append-only evidence. Repeating an observation updates the current file state and keeps
the edge idempotent. A `copy`, `rename`, or `derive` event should put the source in `related_path`
and the resulting file in `path`. A process event with `parent_pid` links to the most recent known
parent process. Snapshot scans retain file presence and hashes, but cannot infer a read that was
never reported by a runner or operating-system audit source.

Tool packages use the `agent-tool.v1` manifest plus a `SKILL.md` and script entrypoints. Validate a
package or discover packages below a directory before wiring promotion into the Tool Center.

```powershell
agent-gc --json tool validate --package .\repo-checker
agent-gc --json tool discover --root .\tools
```

The current CLI slice shares the database, blob store, workspace scanner, and policy checks with the
HTTP adapter. Tool Center publication and CLI promotion commands are the next implementation stage.

## Releases

Published binaries are available from the [GitHub Releases](https://github.com/ylsh001/agent-gc/releases)
page for Windows x64, Linux x64, Intel macOS, and Apple Silicon macOS. Each archive includes the
MIT license, this README, and `config.example.toml`. Verify the adjacent `.sha256` file before
installing a downloaded archive. Release archives are built by GitHub Actions and carry GitHub
artifact attestations.

## Endpoints

```text
GET  /__health
POST /objects
GET  /objects
GET  /objects/{id}
POST /objects/{id}/seal
POST /objects/{id}/ai-review
POST /ai-actions/plan
POST /ai-actions/run
GET  /ai-actions
GET  /ai-actions/{id}
POST /ai-actions/{id}/apply
GET  /objects/{id}/content
POST /objects/{id}/refs
DELETE /objects/{id}/refs/{ref_id}
POST /objects/{id}/promotions
GET  /promotions/{id}
POST /promotions/{id}/approve
POST /promotions/{id}/reject
POST /promotions/{id}/rollback
POST /workspaces
GET  /workspaces/{id}
POST /workspaces/{id}/scan
POST /workspaces/{id}/capture
POST /lineage/events
GET  /lineage/events
POST /lineage/scan
GET  /lineage/graph
POST /sweeps
GET  /sweeps/{id}
POST /path-sweeps
GET  /path-sweeps/{id}
GET  /events
```

All write operations are designed for `Idempotency-Key` and revision checks. The current standalone
service uses `X-Agent-Gc-Actor` for local development. Center integration will replace that header
with the existing principal forwarding contract.

## Development

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Regression and stress tests

With a running service, the regression script checks health, content round trips, expiry cleanup,
reference and pending-promotion protection, promotion idempotency and rollback, workspace capture,
and the event stream. Pass `-WorkspaceRoot` to enable the workspace checks. Pass `-ModelReview` only
when the model environment variables are configured.

```powershell
pwsh -File scripts/regression.ps1 -BaseUrl http://127.0.0.1:18086
pwsh -File scripts/regression.ps1 -BaseUrl http://127.0.0.1:18086 -WorkspaceRoot $PWD
```

The stress script uses PowerShell 7 parallel workers to register and seal objects, reports worker
latency and throughput, then plans and applies cleanup. It exits nonzero on request failures or if
successful objects are left undeleted.

```powershell
pwsh -File scripts/stress.ps1 -BaseUrl http://127.0.0.1:18086 -Concurrency 8 -RequestsPerWorker 50
```

The model evaluation script runs a synthetic 12-question lifecycle exam. It reports accepted-set
accuracy, strict preferred-action accuracy, protected-object safety accuracy, p50/p95 planning and
apply latency, and bounded batch throughput. See [docs/model-evaluation.md](docs/model-evaluation.md)
for the question set and scoring rules.

```powershell
pwsh -File scripts/model-evaluation.ps1 -BaseUrl http://127.0.0.1:18086 -BatchSize 8 `
  -OutputPath .\artifacts\model-evaluation.json
```

`ai-actions` is the model-driven lifecycle flow. `POST /ai-actions/plan` asks the configured
OpenAI-compatible model for proposals for a bounded set of retained objects and stores each
proposal as `proposed`. `POST /ai-actions/{id}/apply` rechecks the object revision, references,
legal hold, expiry, pending promotions, tool kind, and action-specific risk before changing state.
`POST /ai-actions/run` performs the same plan and applies every proposal that passes those checks.

The action policy is deliberately asymmetric. Archive preserves the content and marks the object
as `archived`, and requires confidence at least `0.80` with non-high risk. Organize can change only
a validated name and retention class, with the same model quality gate. Delete requires a
low-risk model result with confidence at least `0.98`, an expired object, no active references,
no legal hold, no pending promotion, and a retained or eligible state. A changed object revision
causes a conflict instead of a write. Promotion requires a tool kind, stored content, low risk,
and confidence at least `0.95`. It creates the normal promotion record. Automatic approval is
disabled unless `AGENT_GC_AI_AUTO_PROMOTE=true`.

Model reviews remain available through `/objects/{id}/ai-review` for compatibility. They are
advisory. New automation should use the action flow below so every write is persisted and
rechecked.

`path-sweeps` is the controlled filesystem cleanup flow. It stores a plan of old files or
directories, checks the root and current modification time again during apply, and records skipped
entries. When a model is configured, path plans use model gating by default. Every candidate must
also receive a low-risk delete decision with confidence at least `0.98`; otherwise it is skipped.
Model-gated plans are limited to 200 candidates per request to bound model calls.
Set `model_gate=false` only for a deliberately rule-only maintenance window. The DSH helper targets
only old two-level session directories under `.dsh\sessions`.
It never removes the DSH home or a project workspace by itself.

```powershell
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Mode Plan -OlderThanDays 30
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Mode Apply -PlanId <plan-id>
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Target StorageSessions -Mode Plan -OlderThanDays 30
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Target Sessions -Depth 1 -EmptyOnly -Mode Plan
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Target Sessions -RuleOnly -Mode Plan
```

The local tool catalogue is deliberately small. It provides a stable target for lifecycle tests,
while publication into the Center `tools` module remains a separate versioned adapter.

