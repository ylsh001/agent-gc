# CLI Binary Plan

## Decision

The product direction is a distributable Rust binary named `agent-gc`. The default user experience
is a command line invocation with a standard configuration file, command line arguments, JSON input,
and JSON or JSONL output. The current Axum service remains a compatibility adapter during migration.
The lifecycle, model, workspace, promotion, and tool-center logic moves into a reusable Rust library
so every entry point shares the same policy checks and audit records.

## Implementation Status

The current CLI provides `init`, `config show`, `doctor`, `serve`, bounded `workspace scan`,
event-backed `workspace watch`, `workspace status`, `artifact list`, Skill plus script package
`tool validate` and `tool discover`, and lineage `scan`, `watch`, `record`, `graph`, and `events`.
TOML settings, environment overrides, JSON output, and the existing HTTP compatibility adapter use
the same runtime configuration and database state. Tool Center publication and CLI promotion
commands remain the next stage of the migration.

## Product Shape

The release contains one executable for each platform.

```text
agent-gc.exe  Windows
agent-gc      Linux
agent-gc      macOS
```

Recommended commands are:

```text
agent-gc init
agent-gc config show
agent-gc workspace scan --root <path>
agent-gc workspace watch --root <path>
agent-gc workspace status
agent-gc artifact list
agent-gc ai plan --root <path>
agent-gc ai apply --plan <path>
agent-gc tool discover --root <path>
agent-gc tool validate --package <path>
agent-gc tool promote --package <path>
agent-gc tool list
agent-gc tool inspect <name>@<version>
agent-gc tool revoke <name>@<version>
agent-gc center sync
agent-gc lineage scan --root <path>
agent-gc lineage watch --root <path>
agent-gc lineage record --input <event.json>
agent-gc lineage graph --path <path>
agent-gc doctor
```

Every command supports `--config`, `--data-dir`, `--json`, `--quiet`, `--verbose`, and `--dry-run`
where the command semantics allow them. Structured input can come from a file or stdin with
`--input` and `--format json|jsonl`.

## Configuration

The default configuration locations are `%APPDATA%/agent-gc/config.toml` on Windows,
`~/.config/agent-gc/config.toml` on Linux, and the standard Application Support directory on macOS.
A workspace may contain `.agent-gc/config.toml`. The merge order is built-in defaults, user config,
workspace config, command line arguments, and environment variables.

```toml
[storage]
data_dir = "~/.local/share/agent-gc"
database = "gc.db"
blob_store = "blobs"

[tool_center]
root = "~/.local/share/agent-gc/tool-center"
scope = "user"

[model]
provider = "openai-compatible"
base_url = "https://api.example.com"
model = "gpt-6.3-astra"
api_key_env = "AGENT_GC_MODEL_API_KEY"
timeout_seconds = 60

[workspace]
watch_interval_seconds = 30
max_files = 100000
max_file_bytes = 134217728
follow_symlinks = false
exclude = [".git/**", "target/**", "node_modules/**", ".agent-gc/**", "tool-center/**"]

[lineage]
roots = ["~/work/project"]
max_files = 5000
max_bytes = 1073741824
watch_interval_seconds = 30

[policy]
delete_confidence = 0.98
promote_confidence = 0.95
auto_promote = false
require_tests = true
require_secret_scan = true
```

The config stores an environment variable name instead of a model secret. A future keyring backend
can be added without changing the command contract.

## Workspace Modes

`workspace scan` performs one bounded recursive scan. `workspace watch` performs an initial scan,
subscribes to platform file events through the Rust `notify` crate, coalesces rapid changes, and
periodically runs a reconciliation scan. The event watcher is not the only source of truth because
child processes and editors can cause missed or transient events.

Only explicitly registered roots are watched. Symlinks are not followed. The blob store, tool
center, dependency directories, and configured excludes are never watched. A workspace outside the
configured allowed roots requires an explicit registration and is still checked canonically before
any read.

## File Lineage and Process Calls

Lineage uses four evidence types. File nodes retain canonical paths and the latest hash, content
nodes identify equal bytes across paths, process nodes retain PID and parent metadata, and event
nodes preserve the source and evidence for every observation. Edges record process file use,
source-to-result copies or derivations, equal content, and parent-child process relationships.

`lineage scan` is a bounded reconciliation pass. `lineage watch` combines `notify` events with a
full scan on every interval so a dropped platform event does not permanently hide a file. Explicit
runner events provide exact operations and process context for files outside a registered workspace.
Portable snapshot mode still cannot prove an unreported read. A runner or OS audit adapter must
submit a `read` event when that distinction matters.

## Tool Package

A promotable tool is a Skill description plus an actual executable script.

```text
repo-checker/
├── manifest.json
├── SKILL.md
├── scripts/
│   ├── run.ps1
│   ├── run.sh
│   └── run.py
├── schemas/
│   ├── input.schema.json
│   └── output.schema.json
├── tests/
│   └── smoke.ps1
└── LICENSE
```

`manifest.json` declares the `agent-tool.v1` protocol, name, version, entrypoints, schemas,
permissions, runtime limits, and tests. Packages are distributed as immutable
`<name>-<version>.agent-tool.tar.zst` archives. A package cannot overwrite an existing name and
version.

## Promotion Flow

```text
workspace discovery
-> Skill and script detection
-> manifest validation
-> secret and dangerous-command scan
-> input/output schema validation
-> sandbox smoke test
-> model promotion decision
-> approval policy
-> immutable package publish
-> Tool Center index update
```

Promotion requires a fixed content hash, a passing test result, no detected secret, declared
permissions, an eligible owner and project, and a model result that meets the configured confidence
and risk thresholds. Human approval remains the default. Automatic approval is a narrow explicit
policy option.

## Tool Center

The initial Tool Center is a local directory and SQLite index.

```text
tool-center/
├── index.sqlite
├── packages/sha256/<digest>/package.tar.zst
├── packages/sha256/<digest>/manifest.json
├── aliases/
└── audit/
```

Scopes are `user`, `project`, and `platform`. A published tool is referenced as
`agent-gc://tools/<scope>/<name>/<version>`. The index stores immutable versions, aliases, owner
and project scope, hashes, promotion evidence, rollback metadata, and revoke state.

## CLI Protocol

The stable integration protocol is versioned JSON over stdin, stdout, and files. A command can emit
JSONL events with this envelope:

```json
{
  "protocol": "agent-gc.v1",
  "command": "tool.promote",
  "request_id": "req_xxx",
  "status": "success",
  "data": {}
}
```

Exit codes are stable. `0` means success, `2` invalid input, `3` policy rejection, `4` model
unavailable, `5` revision conflict, `6` package validation failure, and `7` Tool Center failure.
OpenAPI and JSON Schema describe the optional HTTP adapter. An MCP adapter may expose Tool Center
discovery and invocation, while the CLI and JSONL contract remain usable by any language or runner.

## Rust Layout

```text
src/
├── lib.rs
├── main.rs
├── cli/
├── config/
├── workspace/
├── watcher/
├── artifact/
├── model/
├── promotion/
├── tool_center/
├── protocol/
└── policy/
```

The existing HTTP handlers become a compatibility adapter over this library. The CLI, watcher, test
runner, and future Center adapter call the same core functions rather than duplicating policy logic.

## Release Artifact

`cargo-dist` produces platform archives, checksums, shell completions, and GitHub Releases. Optional
signing can be added with the release pipeline. The binary and the tool package are separate
artifacts. The binary contains the lifecycle engine and CLI. Tool packages contain user-created
Skill documentation and scripts and are stored in the Tool Center.

## Migration Stages

1. Extract current lifecycle and model logic into `agent_gc_core`.
2. Add `clap` commands and TOML configuration while keeping the current HTTP adapter.
3. Add one-shot workspace scan and persistent `workspace watch`.
4. Add Skill plus script package validation and the local Tool Center.
5. Add model-aware promotion tests, sandbox smoke tests, and release packaging.
6. Publish the CLI binary and keep HTTP compatibility until downstream callers migrate.
