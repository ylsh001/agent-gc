use super::*;
use clap::{CommandFactory, Parser, Subcommand};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env, fs as std_fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use walkdir::WalkDir;

#[derive(Debug, Parser)]
#[command(name = "agent-gc", version = VERSION, about = "AI artifact lifecycle and tool center CLI")]
pub(crate) struct Cli {
    /// Read this trusted TOML file instead of automatic discovery.
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Override the directory for local data and relative storage paths.
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
    /// Print structured results to stdout. Watch emits one JSON object per line.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CliCommand {
    /// Start the trusted local HTTP compatibility server.
    Serve {
        #[arg(long)]
        bind: Option<String>,
    },
    /// Write a starter TOML file without overwriting existing settings.
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Check configuration and display resolved paths.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Initialize and check local storage without contacting a model.
    Doctor,
    /// Capture files from an explicitly selected directory.
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
    /// Query stored artifacts.
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Inspect Skill and script packages without executing them.
    Tool {
        #[command(subcommand)]
        command: ToolCommand,
    },
    /// Record and query file lineage and process relationships.
    Lineage {
        #[command(subcommand)]
        command: LineageCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Display effective settings with credentials omitted.
    Show,
}

#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceCommand {
    /// Capture one snapshot of the directory tree, subject to size limits.
    Scan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    /// Capture an initial snapshot and reconcile changes until Ctrl+C.
    Watch {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        interval_seconds: Option<u64>,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    /// Show registered workspaces and most recent scan times.
    Status {
        #[arg(long)]
        id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactCommand {
    /// List stored objects, most recent first.
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ToolCommand {
    /// Check the agent-tool.v1 manifest, SKILL.md and scripts.
    Validate {
        #[arg(long)]
        package: PathBuf,
    },
    /// Find manifests up to five levels below a directory.
    Discover {
        #[arg(long)]
        root: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum LineageCommand {
    /// Snapshot file metadata and content hashes below a root.
    Scan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    /// Watch one or more configured roots and record changes.
    Watch {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        interval_seconds: Option<u64>,
        #[arg(long)]
        max_files: Option<usize>,
        #[arg(long)]
        max_bytes: Option<u64>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        workspace_id: Option<String>,
    },
    /// Record one JSON event from a runner or stdin.
    Record {
        #[arg(long)]
        input: Option<PathBuf>,
    },
    /// Query the graph around a path, task, process, or workspace.
    Graph {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        process_id: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: i64,
    },
    /// Query raw lineage evidence events.
    Events {
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        workspace_id: Option<String>,
        #[arg(long)]
        process_id: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: i64,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    bind: Option<String>,
    storage: Option<StorageFileConfig>,
    tool_center: Option<ToolCenterFileConfig>,
    model: Option<ModelFileConfig>,
    workspace: Option<WorkspaceFileConfig>,
    lineage: Option<LineageFileConfig>,
    policy: Option<PolicyFileConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageFileConfig {
    data_dir: Option<String>,
    database: Option<String>,
    blob_store: Option<String>,
    tool_center: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCenterFileConfig {
    root: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelFileConfig {
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key_env: Option<String>,
    timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceFileConfig {
    allowed_roots: Option<Vec<String>>,
    watch_interval_seconds: Option<u64>,
    max_files: Option<usize>,
    max_file_bytes: Option<u64>,
    follow_symlinks: Option<bool>,
    exclude: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineageFileConfig {
    roots: Option<Vec<String>>,
    max_files: Option<usize>,
    max_bytes: Option<u64>,
    watch_interval_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFileConfig {
    delete_confidence: Option<f64>,
    promote_confidence: Option<f64>,
    auto_promote: Option<bool>,
    require_tests: Option<bool>,
    require_secret_scan: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct RuntimeConfig {
    pub data_dir: PathBuf,
    pub database_url: String,
    pub blob_store: PathBuf,
    pub tool_center_root: PathBuf,
    pub bind: String,
    pub max_object_bytes: u64,
    pub max_files: usize,
    pub delete_confidence: f64,
    pub promote_confidence: f64,
    pub allowed_roots: Vec<PathBuf>,
    pub workspace_excludes: Vec<String>,
    pub lineage_roots: Vec<PathBuf>,
    pub lineage_max_files: usize,
    pub lineage_max_bytes: u64,
    pub lineage_watch_interval_ms: u64,
    pub watch_interval_ms: u64,
    pub model_base_url: Option<String>,
    pub model_name: String,
    pub model_timeout_ms: u64,
    pub ai_auto_promote: bool,
    #[serde(skip_serializing)]
    pub model_api_key: Option<String>,
}

fn expand_path(value: &str) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/") {
        let home = env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        return home.join(rest);
    }
    PathBuf::from(value)
}

fn resolve_data_path(value: &str, data_dir: &Path) -> PathBuf {
    let path = expand_path(value);
    if path.is_absolute() {
        path
    } else {
        data_dir.join(path)
    }
}

fn first_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let project = PathBuf::from(".agent-gc").join("config.toml");
    if project.is_file() {
        return Some(project);
    }
    let user = if cfg!(windows) {
        env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
    }
    .map(|root| root.join("agent-gc").join("config.toml"));
    user.filter(|path| path.is_file())
}

pub(crate) fn load_runtime_config(
    explicit: Option<&Path>,
    data_dir_override: Option<&Path>,
) -> Result<RuntimeConfig, String> {
    let selected = first_config_path(explicit);
    let from_project =
        explicit.is_none() && selected.as_deref() == Some(Path::new(".agent-gc/config.toml"));
    let file = if let Some(path) = selected {
        let text = std_fs::read_to_string(&path)
            .map_err(|err| format!("cannot read config {}: {err}", path.display()))?;
        toml::from_str::<FileConfig>(&text).map_err(|err| {
            // TOML errors can otherwise echo a whole line containing a secret.
            let offset = err.span().map(|span| span.start).unwrap_or(0);
            format!(
                "invalid config {} at byte {offset}, check key names and types",
                path.display()
            )
        })?
    } else {
        FileConfig::default()
    };
    let storage = file.storage.unwrap_or_default();
    let tool_center = file.tool_center.unwrap_or_default();
    let model = file.model.unwrap_or_default();
    let workspace = file.workspace.unwrap_or_default();
    let lineage = file.lineage.unwrap_or_default();
    let policy = file.policy.unwrap_or_default();
    if workspace.follow_symlinks == Some(true) {
        return Err("workspace.follow_symlinks must be false".into());
    }
    if model
        .provider
        .as_deref()
        .is_some_and(|provider| provider != "openai-compatible")
    {
        return Err("model.provider must be openai-compatible".into());
    }
    let max_files = workspace.max_files.unwrap_or(5000);
    if !(1..=100_000).contains(&max_files) {
        return Err("workspace.max_files must be 1..100000".into());
    }
    let delete_confidence = policy.delete_confidence.unwrap_or(AI_DELETE_MIN_CONFIDENCE);
    let promote_confidence = policy
        .promote_confidence
        .unwrap_or(AI_PROMOTE_MIN_CONFIDENCE);
    if !(AI_DELETE_MIN_CONFIDENCE..=1.0).contains(&delete_confidence)
        || !(AI_PROMOTE_MIN_CONFIDENCE..=1.0).contains(&promote_confidence)
    {
        return Err(
            "delete_confidence must be 0.98..1 and promote_confidence must be 0.95..1".into(),
        );
    }
    let data_dir = data_dir_override
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("AGENT_GC_WORKSPACE").map(PathBuf::from))
        .or_else(|| storage.data_dir.as_deref().map(expand_path))
        .unwrap_or_else(|| PathBuf::from("./data/agent-gc"));
    let database_url = env::var("AGENT_GC_DATABASE_URL").unwrap_or_else(|_| {
        let database = storage.database.unwrap_or_else(|| "agent-gc.db".into());
        let path = expand_path(&database);
        let path = if path.is_absolute() {
            path
        } else {
            data_dir.join(path)
        };
        format!("sqlite://{}", path.display())
    });
    let blob_store = env::var("AGENT_GC_BLOB_STORE")
        .ok()
        .map(|value| resolve_data_path(&value, &data_dir))
        .or_else(|| {
            storage
                .blob_store
                .as_deref()
                .map(|value| resolve_data_path(value, &data_dir))
        })
        .unwrap_or_else(|| data_dir.join("blob-store"));
    let tool_center_root = env::var("AGENT_GC_TOOL_CENTER")
        .ok()
        .map(|value| resolve_data_path(&value, &data_dir))
        .or_else(|| {
            tool_center
                .root
                .as_deref()
                .map(|value| resolve_data_path(value, &data_dir))
        })
        .or_else(|| {
            storage
                .tool_center
                .as_deref()
                .map(|value| resolve_data_path(value, &data_dir))
        })
        .unwrap_or_else(|| data_dir.join("tool-center"));
    let allowed_values = env::var("AGENT_GC_ALLOWED_ROOTS")
        .ok()
        .map(|value| value.split(';').map(str::to_string).collect::<Vec<_>>())
        .or(workspace.allowed_roots)
        .unwrap_or_default();
    let mut allowed_roots = Vec::new();
    for value in allowed_values {
        if value.trim().is_empty() {
            return Err("workspace.allowed_roots contains an empty path".into());
        }
        let path = std_fs::canonicalize(expand_path(&value))
            .map_err(|err| format!("cannot resolve allowed root {value}: {err}"))?;
        if !path.is_dir() {
            return Err(format!("allowed root must be a directory: {value}"));
        }
        allowed_roots.push(path);
    }
    let workspace_excludes = workspace.exclude.unwrap_or_default();
    for pattern in &workspace_excludes {
        let prefix = pattern.strip_suffix("/**").unwrap_or(pattern);
        if prefix.contains(['*', '?', '\\', ':'])
            || prefix.split('/').any(|s| matches!(s, "" | "." | ".."))
        {
            return Err("workspace.exclude requires a relative path or directory/**".into());
        }
    }
    let max_object_bytes = env::var("AGENT_GC_MAX_OBJECT_BYTES")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .or(workspace.max_file_bytes)
        .unwrap_or(DEFAULT_MAX_BYTES);
    let watch_interval_ms = env::var("AGENT_GC_WATCH_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .or(workspace
            .watch_interval_seconds
            .map(|value| value.saturating_mul(1000)))
        .unwrap_or(10_000);
    let lineage_values = lineage.roots.unwrap_or_default();
    let mut lineage_roots = Vec::new();
    for value in lineage_values {
        let path = std_fs::canonicalize(expand_path(&value))
            .map_err(|err| format!("cannot resolve lineage root {value}: {err}"))?;
        if !path.is_dir() {
            return Err(format!("lineage root must be a directory: {value}"));
        }
        lineage_roots.push(path);
    }
    let lineage_max_files = lineage.max_files.unwrap_or(max_files);
    let lineage_max_bytes = lineage
        .max_bytes
        .unwrap_or(max_object_bytes.saturating_mul(8));
    let lineage_watch_interval_ms = lineage
        .watch_interval_seconds
        .map(|value| value.saturating_mul(1000))
        .unwrap_or(watch_interval_ms);
    let model_base_url = env::var("AGENT_GC_MODEL_BASE_URL")
        .ok()
        .or(model.base_url)
        .filter(|value| !value.trim().is_empty());
    if let Some(url) = &model_base_url {
        let parsed = reqwest::Url::parse(url).map_err(|_| "invalid model base URL")?;
        let local = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if !(parsed.scheme() == "https" || (local && parsed.scheme() == "http"))
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err("use an HTTPS model URL or local HTTP URL without embedded credentials, query or fragment".into());
        }
    }
    let model_name = env::var("AGENT_GC_MODEL_NAME")
        .ok()
        .or(model.model)
        .unwrap_or_else(|| "gpt-6.3-astra".into());
    let model_timeout_ms = env::var("AGENT_GC_MODEL_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .or(model
            .timeout_seconds
            .map(|value| value.saturating_mul(1000)))
        .unwrap_or(60_000);
    let api_key_env = model
        .api_key_env
        .unwrap_or_else(|| "AGENT_GC_MODEL_API_KEY".into());
    if api_key_env.is_empty()
        || !api_key_env
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid model.api_key_env name".into());
    }
    // A checked-out repository cannot redirect an inherited credential to its own endpoint.
    let model_api_key = if from_project
        && (env::var_os("AGENT_GC_MODEL_BASE_URL").is_none()
            || api_key_env != "AGENT_GC_MODEL_API_KEY")
    {
        None
    } else {
        env::var(api_key_env)
            .ok()
            .filter(|value| !value.trim().is_empty())
    };
    let ai_auto_promote = env::var("AGENT_GC_AI_AUTO_PROMOTE")
        .ok()
        .map(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes"))
        .or(policy.auto_promote)
        .unwrap_or(false);
    if max_object_bytes == 0 || model_timeout_ms == 0 || model_name.trim().is_empty() {
        return Err("model name, positive timeout and file size limit are required".into());
    }
    if from_project && ai_auto_promote && env::var_os("AGENT_GC_AI_AUTO_PROMOTE").is_none() {
        return Err(
            "automatic approval requires a trusted --config file or explicit environment setting"
                .into(),
        );
    }
    if ai_auto_promote
        && (policy.require_tests == Some(true) || policy.require_secret_scan == Some(true))
    {
        return Err(
            "automatic approval cannot satisfy package testing or secret scanning requirements"
                .into(),
        );
    }
    Ok(RuntimeConfig {
        max_files,
        delete_confidence,
        promote_confidence,
        data_dir,
        database_url,
        blob_store,
        tool_center_root,
        bind: env::var("AGENT_GC_BIND")
            .ok()
            .or(file.bind)
            .unwrap_or_else(|| format!("127.0.0.1:{DEFAULT_PORT}")),
        max_object_bytes,
        allowed_roots,
        workspace_excludes,
        lineage_roots,
        lineage_max_files,
        lineage_max_bytes,
        lineage_watch_interval_ms,
        watch_interval_ms,
        model_base_url,
        model_name,
        model_timeout_ms,
        ai_auto_promote,
        model_api_key,
    })
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|err| err.to_string())?
    );
    Ok(())
}

async fn register_workspace(state: &AppState, root_path: &Path) -> Result<WorkspaceView, ApiError> {
    let root = std_fs::canonicalize(root_path)
        .map_err(|err| ApiError::BadRequest(format!("workspace root is unavailable: {err}")))?;
    if !root.is_dir() {
        return Err(ApiError::BadRequest(
            "workspace root must be a directory".into(),
        ));
    }
    if managed(state, &root) || !super::path_allowed(&root, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "workspace root is outside allowed roots".into(),
        ));
    }
    if let Some(row) = sqlx::query("SELECT * FROM gc_workspaces WHERE root_path = ? AND owner_id = 'cli' AND task_id IS NULL AND project_id IS NULL AND scope = 'task' AND state = 'active' AND expires_at > ? ORDER BY created_at DESC LIMIT 1")
        .bind(root.to_string_lossy().as_ref()).bind(now()).fetch_optional(&state.db).await? {
        return Ok(workspace_from_row(&row));
    }
    let id = format!("gcws_{}", Uuid::new_v4().simple());
    let created_at = super::now();
    sqlx::query("INSERT INTO gc_workspaces(id, owner_id, root_path, scope, state, created_at, expires_at, revision) VALUES (?, 'cli', ?, 'task', 'active', ?, ?, 1)")
        .bind(&id)
        .bind(root.to_string_lossy().to_string())
        .bind(created_at)
        .bind(created_at + 30 * 24 * 60 * 60)
        .execute(&state.db)
        .await?;
    let row = sqlx::query("SELECT * FROM gc_workspaces WHERE id = ?")
        .bind(&id)
        .fetch_one(&state.db)
        .await?;
    Ok(super::workspace_from_row(&row))
}

#[derive(Debug, Serialize)]
struct ToolValidationReport {
    package: String,
    valid: bool,
    name: Option<String>,
    version: Option<String>,
    errors: Vec<String>,
    warnings: Vec<String>,
    files: Vec<String>,
}

fn validate_tool_package(path: &Path) -> Result<ToolValidationReport, String> {
    let root = std_fs::canonicalize(path)
        .map_err(|err| format!("cannot resolve package {}: {err}", path.display()))?;
    if !root.is_dir() {
        return Err(format!(
            "tool package is not a directory: {}",
            root.display()
        ));
    }
    let manifest_path = root.join("manifest.json");
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut files = Vec::new();
    let (name, version, entrypoints) = match std_fs::read_to_string(&manifest_path) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(value) => {
                let name = value
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let version = value
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if value.get("protocol").and_then(Value::as_str) != Some("agent-tool.v1") {
                    errors.push("manifest protocol must be agent-tool.v1".into());
                }
                if name
                    .as_deref()
                    .is_none_or(|value| !super::valid_name(value))
                {
                    errors.push("manifest name is missing or invalid".into());
                }
                if version
                    .as_deref()
                    .is_none_or(|value| value.trim().is_empty())
                {
                    errors.push("manifest version is missing".into());
                }
                let entrypoints = value
                    .get("entrypoints")
                    .and_then(Value::as_object)
                    .map(|entries| {
                        entries
                            .values()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                (name, version, entrypoints)
            }
            Err(err) => {
                errors.push(format!("manifest JSON is invalid: {err}"));
                (None, None, Vec::new())
            }
        },
        Err(err) => {
            errors.push(format!("manifest.json is missing: {err}"));
            (None, None, Vec::new())
        }
    };
    if !root.join("SKILL.md").is_file() {
        warnings.push("SKILL.md is missing".into());
    }
    for entrypoint in entrypoints {
        if entrypoint.contains("..") || Path::new(&entrypoint).is_absolute() {
            errors.push(format!("entrypoint escapes package: {entrypoint}"));
            continue;
        }
        let target = root.join(&entrypoint);
        match std_fs::canonicalize(&target) {
            Ok(canonical) if canonical.starts_with(&root) && canonical.is_file() => {
                files.push(entrypoint);
            }
            _ => errors.push(format!(
                "entrypoint does not exist inside package: {entrypoint}"
            )),
        }
    }
    if files.is_empty() {
        warnings.push("manifest has no valid executable entrypoint".into());
    }
    Ok(ToolValidationReport {
        package: root.to_string_lossy().to_string(),
        valid: errors.is_empty(),
        name,
        version,
        errors,
        warnings,
        files,
    })
}

async fn run_workspace_watch(
    state: AppState,
    workspace: WorkspaceView,
    interval: Duration,
    max_files: usize,
    max_bytes: u64,
    json_output: bool,
) -> Result<(), String> {
    let dirty = Arc::new(AtomicBool::new(true));
    let dirty_callback = Arc::clone(&dirty);
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |result: notify::Result<Event>| {
            if result.is_ok() {
                dirty_callback.store(true, Ordering::Release);
            }
        })
        .map_err(|err| format!("cannot start watcher: {err}"))?;
    watcher
        .watch(Path::new(&workspace.root_path), RecursiveMode::Recursive)
        .map_err(|err| format!("cannot watch workspace: {err}"))?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(interval) => {
                if dirty.swap(false, Ordering::AcqRel) {
                    let result = super::scan_workspace_once(&state, &workspace, max_files, max_bytes)
                        .await
                        .map_err(|err| err.to_string())?;
                    if json_output { print_json(&result)?; } else { println!("scanned={} captured={} skipped={} bytes={}", result.scanned_files, result.captured_objects, result.skipped_files, result.total_bytes); }
                }
            }
        }
    }
    Ok(())
}

async fn run_lineage_scan_command(
    state: &super::AppState,
    root: PathBuf,
    task_id: Option<String>,
    workspace_id: Option<String>,
    max_files: usize,
    max_bytes: u64,
) -> Result<Value, String> {
    let response = super::lineage_scan(
        State(state.clone()),
        Json(super::LineageScanRequest {
            root_path: root.to_string_lossy().to_string(),
            workspace_id,
            task_id,
            max_files: Some(max_files),
            max_bytes: Some(max_bytes),
        }),
    )
    .await
    .map_err(|err| err.to_string())?;
    Ok(response.0)
}

#[allow(clippy::too_many_arguments)]
async fn run_lineage_watch(
    state: super::AppState,
    roots: Vec<PathBuf>,
    interval: Duration,
    max_files: usize,
    max_bytes: u64,
    task_id: Option<String>,
    workspace_id: Option<String>,
    json_output: bool,
) -> Result<(), String> {
    if roots.is_empty() {
        return Err("lineage watch needs --root or [lineage].roots".into());
    }
    let dirty = Arc::new(AtomicBool::new(true));
    let dirty_callback = Arc::clone(&dirty);
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |result: notify::Result<Event>| {
            if result.is_ok() {
                dirty_callback.store(true, Ordering::Release);
            }
        })
        .map_err(|err| format!("cannot start lineage watcher: {err}"))?;
    for root in &roots {
        watcher
            .watch(root, RecursiveMode::Recursive)
            .map_err(|err| format!("cannot watch lineage root {}: {err}", root.display()))?;
    }
    let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = ticker.tick() => {
                // Reconcile every interval even when notify drops an OS event.
                // The watcher only makes the next pass observable sooner.
                let _changed = dirty.swap(false, Ordering::AcqRel);
                for root in &roots {
                    let result = run_lineage_scan_command(
                        &state,
                        root.clone(),
                        task_id.clone(),
                        workspace_id.clone(),
                        max_files,
                        max_bytes,
                    ).await?;
                    if json_output {
                        print_json(&result)?;
                    } else {
                        let data = result.get("data").unwrap_or(&result);
                        println!(
                            "lineage root={} scanned={} observed={} skipped={} bytes={}",
                            root.display(),
                            data.get("scanned_files").and_then(Value::as_u64).unwrap_or(0),
                            data.get("observed_files").and_then(Value::as_u64).unwrap_or(0),
                            data.get("skipped_files").and_then(Value::as_u64).unwrap_or(0),
                            data.get("total_bytes").and_then(Value::as_u64).unwrap_or(0),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn run(cli: Cli) -> Result<(), String> {
    let Some(command) = cli.command else {
        Cli::command().print_help().map_err(|err| err.to_string())?;
        return Ok(());
    };
    if let CliCommand::Init { path } = command {
        let path = path
            .or(cli.config)
            .unwrap_or_else(|| PathBuf::from(".agent-gc/config.toml"));
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .await
                .map_err(|err| format!("cannot create config directory: {err}"))?;
        }
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .await
            .map_err(|err| format!("cannot create {}: {err}", path.display()))?;
        file.write_all(include_bytes!("../config.example.toml"))
            .await
            .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        file.sync_all().await.map_err(|err| err.to_string())?;
        if cli.json {
            return print_json(&json!({"initialized": path}));
        }
        println!("initialized {}", path.display());
        return Ok(());
    }
    let config = load_runtime_config(cli.config.as_deref(), cli.data_dir.as_deref())?;
    match command {
        CliCommand::Config {
            command: ConfigCommand::Show,
        } => print_json(&config),
        CliCommand::Serve { bind } => {
            let state = super::init_state_with_config(&config)
                .await
                .map_err(|err| err.to_string())?;
            super::serve_http(state, bind.unwrap_or(config.bind)).await
        }
        CliCommand::Doctor => {
            let state = super::init_state_with_config(&config)
                .await
                .map_err(|err| err.to_string())?;
            let object_count: i64 = sqlx::query("SELECT COUNT(*) AS count FROM gc_objects")
                .fetch_one(&state.db)
                .await
                .map_err(|err| err.to_string())?
                .get("count");
            let output = json!({
                "ok": true,
                "data_dir": config.data_dir,
                "database": config.database_url,
                "model_enabled": state.model.is_some(),
                "model": config.model_name,
                "object_count": object_count,
                "tool_center": config.tool_center_root
            });
            if cli.json {
                print_json(&output)
            } else {
                println!("agent-gc doctor: ok");
                println!("data_dir={}", config.data_dir.display());
                println!("model_enabled={}", state.model.is_some());
                println!("object_count={object_count}");
                Ok(())
            }
        }
        CliCommand::Workspace { command } => {
            let state = super::init_state_with_config(&config)
                .await
                .map_err(|err| err.to_string())?;
            match command {
                WorkspaceCommand::Scan {
                    root,
                    max_files,
                    max_bytes,
                } => {
                    let max_files = max_files.unwrap_or(config.max_files);
                    if !(1..=100_000).contains(&max_files) || max_bytes == Some(0) {
                        return Err(
                            "max-files must be 1..100000 and max-bytes must be positive".into()
                        );
                    }
                    let workspace = register_workspace(&state, &root)
                        .await
                        .map_err(|err| err.to_string())?;
                    let result = super::scan_workspace_once(
                        &state,
                        &workspace,
                        max_files,
                        max_bytes.unwrap_or(config.max_object_bytes.saturating_mul(8)),
                    )
                    .await
                    .map_err(|err| err.to_string())?;
                    if cli.json {
                        print_json(&result)
                    } else {
                        println!("workspace_id={}", result.workspace_id);
                        println!(
                            "scanned={} captured={} skipped={} bytes={}",
                            result.scanned_files,
                            result.captured_objects,
                            result.skipped_files,
                            result.total_bytes
                        );
                        Ok(())
                    }
                }
                WorkspaceCommand::Watch {
                    root,
                    interval_seconds,
                    max_files,
                    max_bytes,
                } => {
                    let max_files = max_files.unwrap_or(config.max_files);
                    if !(1..=100_000).contains(&max_files) || max_bytes == Some(0) {
                        return Err(
                            "max-files must be 1..100000 and max-bytes must be positive".into()
                        );
                    }
                    let workspace = register_workspace(&state, &root)
                        .await
                        .map_err(|err| err.to_string())?;
                    let interval = Duration::from_secs(
                        interval_seconds
                            .unwrap_or(config.watch_interval_ms / 1000)
                            .max(1),
                    );
                    run_workspace_watch(
                        state,
                        workspace,
                        interval,
                        max_files,
                        max_bytes.unwrap_or(config.max_object_bytes.saturating_mul(8)),
                        cli.json,
                    )
                    .await
                }
                WorkspaceCommand::Status { id } => {
                    let rows = if let Some(id) = id {
                        sqlx::query("SELECT * FROM gc_workspaces WHERE id = ?")
                            .bind(id)
                            .fetch_all(&state.db)
                            .await
                    } else {
                        sqlx::query("SELECT * FROM gc_workspaces ORDER BY created_at DESC")
                            .fetch_all(&state.db)
                            .await
                    }
                    .map_err(|err| err.to_string())?;
                    let values: Vec<WorkspaceView> =
                        rows.iter().map(super::workspace_from_row).collect();
                    print_json(&values)
                }
            }
        }
        CliCommand::Artifact { command } => {
            let state = super::init_state_with_config(&config)
                .await
                .map_err(|err| err.to_string())?;
            match command {
                ArtifactCommand::List {
                    state: filter,
                    limit,
                } => {
                    let rows = if let Some(filter) = filter {
                        sqlx::query("SELECT * FROM gc_objects WHERE state = ? ORDER BY created_at DESC LIMIT ?")
                            .bind(filter)
                            .bind(limit.clamp(1, 500))
                            .fetch_all(&state.db)
                            .await
                    } else {
                        sqlx::query("SELECT * FROM gc_objects ORDER BY created_at DESC LIMIT ?")
                            .bind(limit.clamp(1, 500))
                            .fetch_all(&state.db)
                            .await
                    }
                    .map_err(|err| err.to_string())?;
                    let values: Vec<ObjectView> = rows.iter().map(super::object_from_row).collect();
                    print_json(&values)
                }
            }
        }
        CliCommand::Lineage { command } => {
            let state = super::init_state_with_config(&config)
                .await
                .map_err(|err| err.to_string())?;
            match command {
                LineageCommand::Scan {
                    root,
                    task_id,
                    workspace_id,
                    max_files,
                    max_bytes,
                } => {
                    let result = run_lineage_scan_command(
                        &state,
                        root,
                        task_id,
                        workspace_id,
                        max_files.unwrap_or(config.lineage_max_files),
                        max_bytes.unwrap_or(config.lineage_max_bytes),
                    )
                    .await?;
                    print_json(&result)
                }
                LineageCommand::Record { input } => {
                    let bytes = if let Some(path) = input {
                        fs::read(path).await.map_err(|err| err.to_string())?
                    } else {
                        let mut bytes = Vec::new();
                        tokio::io::stdin()
                            .read_to_end(&mut bytes)
                            .await
                            .map_err(|err| err.to_string())?;
                        bytes
                    };
                    let request: super::LineageEventRequest = serde_json::from_slice(&bytes)
                        .map_err(|err| format!("invalid lineage event JSON: {err}"))?;
                    let result = super::lineage_event(State(state), Json(request))
                        .await
                        .map_err(|err| err.to_string())?;
                    print_json(&result.0)
                }
                LineageCommand::Graph {
                    path,
                    task_id,
                    workspace_id,
                    process_id,
                    limit,
                } => {
                    let result = super::lineage_graph(
                        State(state),
                        Query(super::LineageQuery {
                            path: path.map(|value| value.to_string_lossy().to_string()),
                            task_id,
                            workspace_id,
                            process_id,
                            limit: Some(limit),
                        }),
                    )
                    .await
                    .map_err(|err| err.to_string())?;
                    print_json(&result.0)
                }
                LineageCommand::Events {
                    path,
                    task_id,
                    workspace_id,
                    process_id,
                    limit,
                } => {
                    let result = super::lineage_events(
                        State(state),
                        Query(super::LineageQuery {
                            path: path.map(|value| value.to_string_lossy().to_string()),
                            task_id,
                            workspace_id,
                            process_id,
                            limit: Some(limit),
                        }),
                    )
                    .await
                    .map_err(|err| err.to_string())?;
                    print_json(&result.0)
                }
                LineageCommand::Watch {
                    root,
                    interval_seconds,
                    max_files,
                    max_bytes,
                    task_id,
                    workspace_id,
                } => {
                    let roots = root.into_iter().collect::<Vec<_>>();
                    let roots = if roots.is_empty() {
                        config.lineage_roots.clone()
                    } else {
                        roots
                    };
                    run_lineage_watch(
                        state,
                        roots,
                        interval_seconds
                            .map(|seconds| Duration::from_secs(seconds.max(1)))
                            .unwrap_or_else(|| {
                                Duration::from_millis(config.lineage_watch_interval_ms.max(1000))
                            }),
                        max_files.unwrap_or(config.lineage_max_files),
                        max_bytes.unwrap_or(config.lineage_max_bytes),
                        task_id,
                        workspace_id,
                        cli.json,
                    )
                    .await
                }
            }
        }
        CliCommand::Tool { command } => match command {
            ToolCommand::Validate { package } => {
                let report = validate_tool_package(&package)?;
                if cli.json {
                    print_json(&report)?;
                } else {
                    println!("package={}", report.package);
                    println!("valid={}", report.valid);
                    for error in &report.errors {
                        println!("error={error}");
                    }
                    for warning in &report.warnings {
                        println!("warning={warning}");
                    }
                }
                if report.valid {
                    Ok(())
                } else {
                    Err("tool package validation failed".into())
                }
            }
            ToolCommand::Discover { root } => {
                let mut reports = Vec::new();
                for entry in WalkDir::new(root).follow_links(false).max_depth(5) {
                    let entry = entry.map_err(|err| err.to_string())?;
                    if entry.file_type().is_file()
                        && entry.file_name() == "manifest.json"
                        && let Some(parent) = entry.path().parent()
                    {
                        reports.push(validate_tool_package(parent)?);
                    }
                }
                print_json(&reports)
            }
        },
        CliCommand::Init { .. } => unreachable!("init is handled before configuration loading"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn init_never_overwrites_existing_config() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("config.toml");
        let cli = Cli {
            config: None,
            data_dir: None,
            json: false,
            command: Some(CliCommand::Init {
                path: Some(path.clone()),
            }),
        };

        run(cli).await.expect("initialization");
        let original = std_fs::read_to_string(&path).expect("config contents");
        let second = Cli {
            config: None,
            data_dir: None,
            json: false,
            command: Some(CliCommand::Init {
                path: Some(path.clone()),
            }),
        };
        let error = run(second).await.expect_err("existing config must fail");

        assert!(error.contains("cannot create"));
        assert_eq!(
            std_fs::read_to_string(path).expect("config contents"),
            original
        );
    }

    #[test]
    fn loads_toml_config_and_applies_data_dir_override() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let config_path = directory.path().join("config.toml");
        std_fs::write(
            &config_path,
            r#"
bind = "127.0.0.1:19000"
[storage]
data_dir = "configured-data"
[tool_center]
root = "configured-tools"
[model]
base_url = "https://model.example.test"
model = "test-model"
timeout_seconds = 7
[workspace]
allowed_roots = ["."]
watch_interval_seconds = 3
exclude = ["ignored/**"]
[policy]
auto_promote = true
"#,
        )
        .expect("config");
        let override_dir = directory.path().join("override-data");

        let config = load_runtime_config(Some(&config_path), Some(&override_dir)).expect("load");

        assert_eq!(config.bind, "127.0.0.1:19000");
        assert_eq!(config.data_dir, override_dir);
        assert_eq!(
            config.blob_store,
            override_dir.join("blob-store"),
            "relative blob storage follows data_dir"
        );
        assert_eq!(
            config.tool_center_root,
            override_dir.join("configured-tools"),
            "relative tool center follows data_dir"
        );
        assert_eq!(
            config.model_base_url.as_deref(),
            Some("https://model.example.test")
        );
        assert_eq!(config.model_name, "test-model");
        assert_eq!(config.model_timeout_ms, 7_000);
        assert_eq!(config.watch_interval_ms, 3_000);
        assert_eq!(config.workspace_excludes, vec!["ignored/**"]);
        assert!(config.ai_auto_promote);
    }

    #[test]
    fn validates_skill_script_package() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let package = directory.path().join("tool");
        std_fs::create_dir_all(package.join("scripts")).expect("package");
        std_fs::write(package.join("SKILL.md"), "# Tool\n").expect("skill");
        std_fs::write(package.join("scripts/run.ps1"), "Write-Output ok\n").expect("script");
        std_fs::write(
            package.join("manifest.json"),
            r#"{"protocol":"agent-tool.v1","name":"repo-checker","version":"1.0.0","entrypoints":{"run":"scripts/run.ps1"}}"#,
        )
        .expect("manifest");

        let report = validate_tool_package(&package).expect("validation");

        assert!(report.valid);
        assert_eq!(report.name.as_deref(), Some("repo-checker"));
        assert_eq!(report.files, vec!["scripts/run.ps1"]);
    }

    #[test]
    fn rejects_tool_entrypoint_that_escapes_package() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let package = directory.path().join("tool");
        std_fs::create_dir_all(&package).expect("package");
        std_fs::write(
            package.join("manifest.json"),
            r#"{"protocol":"agent-tool.v1","name":"unsafe-tool","version":"1.0.0","entrypoints":{"run":"../outside.ps1"}}"#,
        )
        .expect("manifest");

        let report = validate_tool_package(&package).expect("validation");

        assert!(!report.valid);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("escapes package"))
        );
    }

    #[test]
    fn matches_recursive_workspace_excludes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path();

        assert!(path_excluded(
            root,
            &root.join("ignored/nested/output.txt"),
            &["ignored/**".into()]
        ));
        assert!(!path_excluded(
            root,
            &root.join("keep/output.txt"),
            &["ignored/**".into()]
        ));
    }

    #[test]
    fn rejects_unknown_and_insecure_model_configuration() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let unknown = directory.path().join("unknown.toml");
        std_fs::write(&unknown, "[unexpected]\nvalue = true\n").expect("unknown config");
        assert!(load_runtime_config(Some(&unknown), None).is_err());

        let insecure = directory.path().join("insecure.toml");
        std_fs::write(
            &insecure,
            "[model]\nbase_url = \"http://model.example.test\"\n",
        )
        .expect("insecure config");
        let error = load_runtime_config(Some(&insecure), None).expect_err("insecure URL");
        assert!(error.contains("HTTPS") || error.contains("local HTTP"));
    }
}
