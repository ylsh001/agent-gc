use super::*;
use clap::{Parser, Subcommand};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::json;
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
use walkdir::WalkDir;

#[derive(Debug, Parser)]
#[command(name = "agent-gc", version = VERSION, about = "AI artifact lifecycle and tool center CLI")]
pub(crate) struct Cli {
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CliCommand {
    Serve {
        #[arg(long)]
        bind: Option<String>,
    },
    Init {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Doctor,
    Workspace {
        #[command(subcommand)]
        command: WorkspaceCommand,
    },
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    Tool {
        #[command(subcommand)]
        command: ToolCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    Show,
}

#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceCommand {
    Scan {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value_t = 5000)]
        max_files: usize,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    Watch {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        interval_seconds: Option<u64>,
        #[arg(long, default_value_t = 5000)]
        max_files: usize,
        #[arg(long)]
        max_bytes: Option<u64>,
    },
    Status {
        #[arg(long)]
        id: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactCommand {
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ToolCommand {
    Validate {
        #[arg(long)]
        package: PathBuf,
    },
    Discover {
        #[arg(long)]
        root: PathBuf,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FileConfig {
    bind: Option<String>,
    storage: Option<StorageFileConfig>,
    tool_center: Option<ToolCenterFileConfig>,
    model: Option<ModelFileConfig>,
    workspace: Option<WorkspaceFileConfig>,
    policy: Option<PolicyFileConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StorageFileConfig {
    data_dir: Option<String>,
    database: Option<String>,
    blob_store: Option<String>,
    tool_center: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ToolCenterFileConfig {
    root: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ModelFileConfig {
    provider: Option<String>,
    base_url: Option<String>,
    model: Option<String>,
    api_key_env: Option<String>,
    timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkspaceFileConfig {
    allowed_roots: Option<Vec<String>>,
    watch_interval_seconds: Option<u64>,
    max_files: Option<usize>,
    max_file_bytes: Option<u64>,
    follow_symlinks: Option<bool>,
    exclude: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    pub allowed_roots: Vec<PathBuf>,
    pub workspace_excludes: Vec<String>,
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
    let user = env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .map(|root| root.join("agent-gc").join("config.toml"));
    user.filter(|path| path.is_file())
}

pub(crate) fn load_runtime_config(
    explicit: Option<&Path>,
    data_dir_override: Option<&Path>,
) -> Result<RuntimeConfig, String> {
    let file = if let Some(path) = first_config_path(explicit) {
        let text = std_fs::read_to_string(&path)
            .map_err(|err| format!("cannot read config {}: {err}", path.display()))?;
        toml::from_str::<FileConfig>(&text)
            .map_err(|err| format!("invalid config {}: {err}", path.display()))?
    } else {
        FileConfig::default()
    };
    let storage = file.storage.unwrap_or_default();
    let tool_center = file.tool_center.unwrap_or_default();
    let model = file.model.unwrap_or_default();
    let workspace = file.workspace.unwrap_or_default();
    let policy = file.policy.unwrap_or_default();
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
    let allowed_roots = allowed_values
        .into_iter()
        .filter_map(|value| std_fs::canonicalize(value).ok())
        .filter(|path| path.is_dir())
        .collect();
    let workspace_excludes = workspace.exclude.unwrap_or_default();
    let model_base_url = env::var("AGENT_GC_MODEL_BASE_URL")
        .ok()
        .or(model.base_url)
        .filter(|value| !value.trim().is_empty());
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
    let model_api_key = env::var(api_key_env).ok().filter(|value| !value.is_empty());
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
    let ai_auto_promote = env::var("AGENT_GC_AI_AUTO_PROMOTE")
        .ok()
        .map(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "yes"))
        .or(policy.auto_promote)
        .unwrap_or(false);
    Ok(RuntimeConfig {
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
    if root.starts_with(&state.blobs.root) || !super::path_allowed(&root, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "workspace root is outside allowed roots".into(),
        ));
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

pub(crate) async fn run(cli: Cli) -> Result<(), String> {
    let command = cli.command.unwrap_or(CliCommand::Serve { bind: None });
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
        let contents = r#"bind = "127.0.0.1:18086"

[storage]
data_dir = "~/.local/share/agent-gc"
database = "agent-gc.db"
blob_store = "blob-store"

[tool_center]
root = "tool-center"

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

[policy]
delete_confidence = 0.98
promote_confidence = 0.95
auto_promote = false
require_tests = true
require_secret_scan = true
"#;
        fs::write(&path, contents)
            .await
            .map_err(|err| format!("cannot write config {}: {err}", path.display()))?;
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
}
