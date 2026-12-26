use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use chrono::Utc;
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow},
};
use std::{
    env,
    path::{Path as FsPath, PathBuf},
    str::FromStr,
    time::{Duration, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::fs;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};
use uuid::Uuid;
use walkdir::WalkDir;

const VERSION: &str = "0.1.0";
const DEFAULT_PORT: u16 = 18086;
const DEFAULT_MAX_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone)]
struct AppState {
    db: SqlitePool,
    blobs: BlobStore,
    max_object_bytes: u64,
    model: Option<ModelClient>,
    allowed_roots: Vec<PathBuf>,
    watch_interval_ms: u64,
}

#[derive(Clone)]
struct BlobStore {
    root: PathBuf,
    staging: PathBuf,
    max_bytes: u64,
}

#[derive(Clone)]
struct ModelClient {
    http: HttpClient,
    base_url: String,
    api_key: String,
    model: String,
}

#[derive(Debug, Serialize)]
struct ModelReview {
    action: String,
    confidence: f64,
    reason: String,
    suggested_retention: Option<String>,
}

impl BlobStore {
    async fn new(root: PathBuf, max_bytes: u64) -> Result<Self, ApiError> {
        let staging = root.join("staging");
        fs::create_dir_all(&staging).await.map_err(ApiError::io)?;
        fs::create_dir_all(root.join("objects").join("sha256"))
            .await
            .map_err(ApiError::io)?;
        Ok(Self {
            root,
            staging,
            max_bytes,
        })
    }

    fn path_for(&self, digest: &str) -> Result<PathBuf, ApiError> {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::BadRequest("invalid sha256".into()));
        }
        Ok(self
            .root
            .join("objects")
            .join("sha256")
            .join(&digest[..2])
            .join(&digest[2..4])
            .join(digest))
    }

    async fn put(
        &self,
        bytes: &[u8],
        expected: Option<&str>,
    ) -> Result<(String, String), ApiError> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(ApiError::TooLarge(self.max_bytes));
        }
        let digest = hex::encode(Sha256::digest(bytes));
        if let Some(expected) = expected
            && !expected.eq_ignore_ascii_case(&digest)
        {
            return Err(ApiError::Integrity("sha256 does not match content".into()));
        }
        let target = self.path_for(&digest)?;
        if fs::try_exists(&target).await.map_err(ApiError::io)? {
            return Ok((digest.clone(), format!("cas://sha256/{digest}")));
        }
        fs::create_dir_all(target.parent().expect("cas parent"))
            .await
            .map_err(ApiError::io)?;
        let temp = self.staging.join(format!("{}.part", Uuid::new_v4()));
        fs::write(&temp, bytes).await.map_err(ApiError::io)?;
        if let Err(err) = fs::rename(&temp, &target).await {
            let _ = fs::remove_file(&temp).await;
            if !fs::try_exists(&target).await.map_err(ApiError::io)? {
                return Err(ApiError::io(err));
            }
        }
        Ok((digest.clone(), format!("cas://sha256/{digest}")))
    }

    async fn read(&self, storage_ref: &str) -> Result<Vec<u8>, ApiError> {
        let digest = storage_ref
            .strip_prefix("cas://sha256/")
            .ok_or_else(|| ApiError::NotFound("object content is external".into()))?;
        let path = self.path_for(digest)?;
        fs::read(path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ApiError::NotFound("object content is missing".into())
            } else {
                ApiError::io(err)
            }
        })
    }

    async fn remove(&self, storage_ref: Option<&str>) -> Result<(), ApiError> {
        let Some(storage_ref) = storage_ref else {
            return Ok(());
        };
        let Some(digest) = storage_ref.strip_prefix("cas://sha256/") else {
            return Ok(());
        };
        match fs::remove_file(self.path_for(digest)?).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ApiError::io(err)),
        }
    }
}

#[derive(Debug, Error)]
enum ApiError {
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("too large: {0}")]
    TooLarge(u64),
    #[error("integrity failure: {0}")]
    Integrity(String),
    #[error("model failure: {0}")]
    Model(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl ApiError {
    fn io(err: std::io::Error) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<sqlx::migrate::MigrateError> for ApiError {
    fn from(err: sqlx::migrate::MigrateError) -> Self {
        Self::Internal(err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, retryable) = match &self {
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "GC-1001", false),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "GC-1002", false),
            Self::Conflict(_) => (StatusCode::CONFLICT, "GC-1003", false),
            Self::TooLarge(_) => (StatusCode::PAYLOAD_TOO_LARGE, "GC-1004", false),
            Self::Integrity(_) => (StatusCode::UNPROCESSABLE_ENTITY, "GC-1005", false),
            Self::Model(_) => (StatusCode::BAD_GATEWAY, "GC-1010", true),
            Self::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "GC-1030", true),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "GC-1000", true),
        };
        (
            status,
            Json(json!({
                "ok": false,
                "error": {
                    "code": code,
                    "message": self.to_string(),
                    "source": "agent-gc",
                    "category": "lifecycle",
                    "retryable": retryable
                }
            })),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize, Default)]
struct SourceInput {
    task_id: Option<String>,
    attempt: Option<i64>,
    delegation_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ObjectRefInput {
    ref_type: String,
    ref_id: String,
}

#[derive(Debug, Deserialize)]
struct RegisterObjectRequest {
    kind: String,
    name: String,
    #[serde(default)]
    source: SourceInput,
    owner_id: Option<String>,
    project_id: Option<String>,
    scope: Option<String>,
    retention: Option<String>,
    sha256: Option<String>,
    size: Option<i64>,
    mime: Option<String>,
    storage_ref: Option<String>,
    manifest_ref: Option<String>,
    content_base64: Option<String>,
    expires_at: Option<i64>,
    legal_hold: Option<bool>,
    #[serde(default)]
    refs: Vec<ObjectRefInput>,
}

#[derive(Debug, Deserialize)]
struct PromotionRequest {
    target: Option<String>,
    scope: String,
    project_id: Option<String>,
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct DecisionRequest {
    expected_revision: Option<i64>,
    approved_by: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RefRequest {
    ref_type: String,
    ref_id: String,
}

#[derive(Debug, Deserialize)]
struct SweepRequest {
    mode: String,
    policy_version: Option<String>,
    plan_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    state: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct EventQuery {
    after: Option<i64>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct CreateWorkspaceRequest {
    root_path: String,
    task_id: Option<String>,
    owner_id: Option<String>,
    project_id: Option<String>,
    scope: Option<String>,
    expires_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ScanWorkspaceRequest {
    max_files: Option<usize>,
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CapturePathRequest {
    path: String,
    operation: Option<String>,
    process_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct WorkspaceView {
    id: String,
    task_id: Option<String>,
    owner_id: String,
    project_id: Option<String>,
    root_path: String,
    scope: String,
    state: String,
    created_at: i64,
    last_scan_at: Option<i64>,
    expires_at: Option<i64>,
    revision: i64,
}

#[derive(Debug, Serialize)]
struct ScanView {
    workspace_id: String,
    scanned_files: usize,
    captured_objects: usize,
    skipped_files: usize,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ObjectView {
    id: String,
    kind: String,
    name: String,
    source_task_id: Option<String>,
    source_attempt_id: Option<i64>,
    source_delegation_id: Option<String>,
    owner_id: String,
    project_id: Option<String>,
    scope: String,
    state: String,
    retention_class: String,
    sha256: String,
    size: i64,
    mime: String,
    storage_ref: Option<String>,
    manifest_ref: Option<String>,
    legal_hold: bool,
    created_at: i64,
    expires_at: Option<i64>,
    revision: i64,
}

#[derive(Debug, Serialize)]
struct PromotionView {
    id: String,
    object_id: String,
    target: String,
    scope: String,
    project_id: Option<String>,
    name: String,
    version: String,
    state: String,
    actor_id: String,
    approved_by: Option<String>,
    tool_ref: Option<String>,
    error: Option<String>,
    created_at: i64,
    updated_at: i64,
    revision: i64,
}

#[derive(Debug, Serialize)]
struct SweepView {
    id: String,
    mode: String,
    state: String,
    policy_version: String,
    plan_digest: String,
    candidate_count: usize,
    deleted_count: i64,
    created_at: i64,
    applied_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct PathSweepRequest {
    mode: String,
    root_path: Option<String>,
    plan_id: Option<String>,
    policy_version: Option<String>,
    older_than_seconds: Option<i64>,
    entry_type: Option<String>,
    depth: Option<usize>,
    max_entries: Option<usize>,
    empty_only: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PathCandidate {
    path: String,
    kind: String,
    size: u64,
    modified_at: i64,
}

#[derive(Debug, Serialize)]
struct PathSweepView {
    id: String,
    root_path: String,
    mode: String,
    state: String,
    policy_version: String,
    cutoff_at: i64,
    entry_type: String,
    depth: usize,
    empty_only: bool,
    plan_digest: String,
    candidate_count: usize,
    candidate_bytes: u64,
    deleted_count: i64,
    skipped_count: i64,
    created_at: i64,
    applied_at: Option<i64>,
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn actor(headers: &HeaderMap) -> String {
    headers
        .get("x-ac-principal-id")
        .or_else(|| headers.get("x-agent-gc-actor"))
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or("local")
        .to_string()
}

fn default_retention(value: Option<&str>) -> &'static str {
    match value.unwrap_or("candidate") {
        "cache" => "cache",
        "failed" => "failed",
        "completed" => "completed",
        _ => "candidate",
    }
}

fn retention_seconds(class: &str) -> i64 {
    match class {
        "cache" => 24 * 60 * 60,
        "failed" => 7 * 24 * 60 * 60,
        "completed" => 30 * 24 * 60 * 60,
        _ => 14 * 24 * 60 * 60,
    }
}

fn valid_scope(scope: &str) -> bool {
    matches!(scope, "task" | "user" | "project" | "platform")
}

fn valid_kind(kind: &str) -> bool {
    matches!(
        kind,
        "tool_bundle" | "skill" | "mcp" | "cli" | "report" | "log" | "cache" | "snapshot" | "file"
    )
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b' '))
        && !name.contains("..")
}

impl ModelClient {
    async fn review(&self, object: &ObjectView) -> Result<ModelReview, ApiError> {
        let metadata = json!({
            "kind": object.kind,
            "name": object.name,
            "scope": object.scope,
            "size": object.size,
            "mime": object.mime,
            "sha256": object.sha256,
            "retention_class": object.retention_class,
            "source_task_id": object.source_task_id,
            "source_attempt_id": object.source_attempt_id,
            "source_delegation_id": object.source_delegation_id,
            "project_id": object.project_id,
            "manifest_ref": object.manifest_ref
        });
        let system = "You are an artifact lifecycle reviewer. Review only the supplied metadata. Do not invent file contents, credentials, permissions, or task context. Return one JSON object with action set to keep, review, purge, or promote, confidence as a number from 0 to 1, reason as a short sentence, and optional suggested_retention set to cache, failed, completed, or candidate. This is advisory only and never authorizes deletion.";
        let response = self
            .http
            .post(format!("{}/v1/chat/completions", self.base_url))
            .bearer_auth(&self.api_key)
            .json(&json!({
                "model": self.model,
                "temperature": 0,
                "max_tokens": 300,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": metadata.to_string()}
                ]
            }))
            .send()
            .await
            .map_err(|err| ApiError::Model(format!("model request failed: {err}")))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|err| ApiError::Model(format!("invalid model response: {err}")))?;
        if !status.is_success() {
            let message = body
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("model provider returned an error");
            return Err(ApiError::Model(format!(
                "model provider {status}: {message}"
            )));
        }
        let content = body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::Model("model response has no message content".into()))?;
        parse_model_review(content)
    }
}

fn parse_model_review(content: &str) -> Result<ModelReview, ApiError> {
    let trimmed = content.trim();
    let json_text = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|text| text.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed);
    let start = json_text
        .find('{')
        .ok_or_else(|| ApiError::Model("model did not return JSON".into()))?;
    let end = json_text
        .rfind('}')
        .ok_or_else(|| ApiError::Model("model did not return complete JSON".into()))?;
    let value: Value = serde_json::from_str(&json_text[start..=end])
        .map_err(|err| ApiError::Model(format!("model JSON parse failed: {err}")))?;
    let action = value
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Model("model review action is missing".into()))?;
    if !matches!(action, "keep" | "review" | "purge" | "promote") {
        return Err(ApiError::Model("model review action is invalid".into()));
    }
    let confidence = value
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let reason = value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("no reason supplied")
        .chars()
        .take(2000)
        .collect::<String>();
    let suggested_retention = value
        .get("suggested_retention")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "cache" | "failed" | "completed" | "candidate"))
        .map(str::to_string);
    Ok(ModelReview {
        action: action.to_string(),
        confidence,
        reason,
        suggested_retention,
    })
}

fn object_from_row(row: &SqliteRow) -> ObjectView {
    ObjectView {
        id: row.get("id"),
        kind: row.get("kind"),
        name: row.get("name"),
        source_task_id: row.get("source_task_id"),
        source_attempt_id: row.get("source_attempt_id"),
        source_delegation_id: row.get("source_delegation_id"),
        owner_id: row.get("owner_id"),
        project_id: row.get("project_id"),
        scope: row.get("scope"),
        state: row.get("state"),
        retention_class: row.get("retention_class"),
        sha256: row.get("sha256"),
        size: row.get("size"),
        mime: row.get("mime"),
        storage_ref: row.get("storage_ref"),
        manifest_ref: row.get("manifest_ref"),
        legal_hold: row.get::<i64, _>("legal_hold") != 0,
        created_at: row.get("created_at"),
        expires_at: row.get("expires_at"),
        revision: row.get("revision"),
    }
}

fn promotion_from_row(row: &SqliteRow) -> PromotionView {
    PromotionView {
        id: row.get("id"),
        object_id: row.get("object_id"),
        target: row.get("target"),
        scope: row.get("scope"),
        project_id: row.get("project_id"),
        name: row.get("name"),
        version: row.get("version"),
        state: row.get("state"),
        actor_id: row.get("actor_id"),
        approved_by: row.get("approved_by"),
        tool_ref: row.get("tool_ref"),
        error: row.get("error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        revision: row.get("revision"),
    }
}

fn sweep_from_row(row: &SqliteRow, candidate_count: usize) -> SweepView {
    SweepView {
        id: row.get("id"),
        mode: row.get("mode"),
        state: row.get("state"),
        policy_version: row.get("policy_version"),
        plan_digest: row.get("plan_digest"),
        candidate_count,
        deleted_count: row.get("deleted_count"),
        created_at: row.get("created_at"),
        applied_at: row.get("applied_at"),
    }
}

fn workspace_from_row(row: &SqliteRow) -> WorkspaceView {
    WorkspaceView {
        id: row.get("id"),
        task_id: row.get("task_id"),
        owner_id: row.get("owner_id"),
        project_id: row.get("project_id"),
        root_path: row.get("root_path"),
        scope: row.get("scope"),
        state: row.get("state"),
        created_at: row.get("created_at"),
        last_scan_at: row.get("last_scan_at"),
        expires_at: row.get("expires_at"),
        revision: row.get("revision"),
    }
}

fn path_allowed(path: &FsPath, allowed_roots: &[PathBuf]) -> bool {
    allowed_roots.is_empty() || allowed_roots.iter().any(|root| path.starts_with(root))
}

fn relative_name(root: &FsPath, path: &FsPath) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn skip_directory(path: &FsPath) -> bool {
    path.file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|name| {
            matches!(
                name,
                ".git" | "target" | "node_modules" | "blob-store" | ".agent-gc"
            )
        })
}

async fn workspace_row(state: &AppState, id: &str) -> Result<SqliteRow, ApiError> {
    sqlx::query("SELECT * FROM gc_workspaces WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("workspace not found".into()))
}

async fn create_workspace(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateWorkspaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let root = std::fs::canonicalize(&request.root_path)
        .map_err(|err| ApiError::BadRequest(format!("workspace root is unavailable: {err}")))?;
    if !root.is_dir() {
        return Err(ApiError::BadRequest(
            "workspace root must be a directory".into(),
        ));
    }
    if root.starts_with(&state.blobs.root) || !path_allowed(&root, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "workspace root is outside allowed roots".into(),
        ));
    }
    let scope = request.scope.as_deref().unwrap_or("task");
    if !valid_scope(scope) {
        return Err(ApiError::BadRequest("invalid workspace scope".into()));
    }
    let id = format!("gcws_{}", Uuid::new_v4().simple());
    let created_at = now();
    let expires_at = request.expires_at.or(Some(created_at + 30 * 24 * 60 * 60));
    sqlx::query("INSERT INTO gc_workspaces(id, task_id, owner_id, project_id, root_path, scope, state, created_at, expires_at, revision) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, 1)")
        .bind(&id)
        .bind(&request.task_id)
        .bind(request.owner_id.unwrap_or_else(|| actor(&headers)))
        .bind(&request.project_id)
        .bind(root.to_string_lossy().to_string())
        .bind(scope)
        .bind(created_at)
        .bind(expires_at)
        .execute(&state.db)
        .await?;
    let row = workspace_row(&state, &id).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"ok": true, "data": workspace_from_row(&row)})),
    ))
}

async fn get_workspace(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = workspace_row(&state, &id).await?;
    Ok(Json(json!({"ok": true, "data": workspace_from_row(&row)})))
}

async fn capture_existing_file(
    state: &AppState,
    workspace: &WorkspaceView,
    path: &FsPath,
    operation: &str,
    process_id: Option<&str>,
) -> Result<Option<String>, ApiError> {
    let metadata = fs::symlink_metadata(path).await.map_err(ApiError::io)?;
    if !metadata.is_file() {
        return Ok(None);
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|err| ApiError::BadRequest(format!("captured path is unavailable: {err}")))?;
    let root = PathBuf::from(&workspace.root_path);
    if !canonical.starts_with(&root) || !path_allowed(&canonical, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "captured path is outside workspace roots".into(),
        ));
    }
    let bytes = fs::read(&canonical).await.map_err(ApiError::io)?;
    if bytes.len() as u64 > state.max_object_bytes {
        return Err(ApiError::TooLarge(state.max_object_bytes));
    }
    let (digest, storage_ref) = state.blobs.put(&bytes, None).await?;
    let source_path = canonical.to_string_lossy().to_string();
    let existing = sqlx::query("SELECT id FROM gc_objects WHERE workspace_id = ? AND source_path = ? AND sha256 = ? AND state != 'deleted'")
        .bind(&workspace.id)
        .bind(&source_path)
        .bind(&digest)
        .fetch_optional(&state.db)
        .await?;
    let (object_id, state_value) = if let Some(row) = existing {
        (row.get::<String, _>("id"), "duplicate")
    } else {
        let object_id = format!("gcobj_{}", Uuid::new_v4().simple());
        let created_at = now();
        let name = relative_name(&root, &canonical);
        sqlx::query("INSERT INTO gc_objects(id, kind, name, source_task_id, owner_id, project_id, scope, state, retention_class, sha256, size, mime, storage_ref, workspace_id, source_path, created_at, expires_at, revision) VALUES (?, 'file', ?, ?, ?, ?, ?, 'retained', 'candidate', ?, ?, 'application/octet-stream', ?, ?, ?, ?, ?, 1)")
            .bind(&object_id)
            .bind(if valid_name(&name) { name } else { object_id.clone() })
            .bind(&workspace.task_id)
            .bind(&workspace.owner_id)
            .bind(&workspace.project_id)
            .bind(&workspace.scope)
            .bind(&digest)
            .bind(i64::try_from(bytes.len()).map_err(|_| ApiError::TooLarge(state.max_object_bytes))?)
            .bind(&storage_ref)
            .bind(&workspace.id)
            .bind(&source_path)
            .bind(created_at)
            .bind(created_at + retention_seconds("candidate"))
            .execute(&state.db)
            .await?;
        sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.captured', ?, ?, ?)")
            .bind(&object_id)
            .bind(json!({"workspace_id": workspace.id, "source_path": source_path, "operation": operation}).to_string())
            .bind(now())
            .execute(&state.db)
            .await?;
        (object_id, "captured")
    };
    sqlx::query("INSERT INTO gc_file_observations(id, workspace_id, path, operation, process_id, observed_at, captured_object_id, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(format!("gcobs_{}", Uuid::new_v4().simple()))
        .bind(&workspace.id)
        .bind(&source_path)
        .bind(operation)
        .bind(process_id)
        .bind(now())
        .bind(&object_id)
        .bind(state_value)
        .execute(&state.db)
        .await?;
    Ok(Some(object_id))
}

async fn capture_path(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<CapturePathRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace = workspace_from_row(&workspace_row(&state, &id).await?);
    let path = std::fs::canonicalize(&request.path)
        .map_err(|err| ApiError::BadRequest(format!("captured path is unavailable: {err}")))?;
    let root = PathBuf::from(&workspace.root_path);
    if !path.starts_with(&root) || !path_allowed(&path, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "captured path is outside workspace".into(),
        ));
    }
    let operation = request.operation.as_deref().unwrap_or("modify");
    if !matches!(operation, "create" | "modify" | "rename") {
        return Err(ApiError::BadRequest("invalid capture operation".into()));
    }
    let object_id = capture_existing_file(
        &state,
        &workspace,
        &path,
        operation,
        request.process_id.as_deref(),
    )
    .await?;
    Ok(Json(
        json!({"ok": true, "data": {"workspace_id": id, "captured": object_id.is_some(), "object_id": object_id}}),
    ))
}

async fn scan_workspace_once(
    state: &AppState,
    workspace: &WorkspaceView,
    max_files: usize,
    max_bytes: u64,
) -> Result<ScanView, ApiError> {
    let root = PathBuf::from(&workspace.root_path);
    let mut result = ScanView {
        workspace_id: workspace.id.clone(),
        scanned_files: 0,
        captured_objects: 0,
        skipped_files: 0,
        total_bytes: 0,
    };
    for entry in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0 || !(entry.file_type().is_dir() && skip_directory(entry.path()))
        })
    {
        if result.scanned_files >= max_files {
            result.skipped_files += 1;
            break;
        }
        let Ok(entry) = entry else {
            result.skipped_files += 1;
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        result.scanned_files += 1;
        let Ok(metadata) = entry.metadata() else {
            result.skipped_files += 1;
            continue;
        };
        result.total_bytes = result.total_bytes.saturating_add(metadata.len());
        if result.total_bytes > max_bytes || metadata.len() > state.max_object_bytes {
            result.skipped_files += 1;
            continue;
        }
        match capture_existing_file(state, workspace, entry.path(), "scan", None).await {
            Ok(Some(_)) => result.captured_objects += 1,
            Ok(None) | Err(_) => result.skipped_files += 1,
        }
    }
    sqlx::query("UPDATE gc_workspaces SET last_scan_at = ?, revision = revision + 1 WHERE id = ?")
        .bind(now())
        .bind(&workspace.id)
        .execute(&state.db)
        .await?;
    Ok(result)
}

async fn scan_workspace(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<ScanWorkspaceRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace = workspace_from_row(&workspace_row(&state, &id).await?);
    let result = scan_workspace_once(
        &state,
        &workspace,
        request.max_files.unwrap_or(5000).clamp(1, 100_000),
        request
            .max_bytes
            .unwrap_or(state.max_object_bytes.saturating_mul(8)),
    )
    .await?;
    Ok(Json(json!({"ok": true, "data": result})))
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "module": "agent-gc",
        "version": VERSION,
        "description": "AI task artifact cleanup and tool promotion",
        "capabilities": ["artifact-lifecycle", "tool-promotion", "sweep-preview", "workspace-scan", "path-capture"],
        "model_review": state.model.is_some(),
        "routes": ["/objects", "/workspaces", "/promotions", "/sweeps", "/events"]
    }))
}

async fn register_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RegisterObjectRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_kind(&request.kind) || !valid_name(&request.name) {
        return Err(ApiError::BadRequest("invalid object kind or name".into()));
    }
    let scope = request.scope.as_deref().unwrap_or("task");
    if !valid_scope(scope) {
        return Err(ApiError::BadRequest("invalid scope".into()));
    }
    let retention = default_retention(request.retention.as_deref());
    let (digest, storage_ref, size) = if let Some(encoded) = request.content_base64.as_deref() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| ApiError::BadRequest("invalid content_base64".into()))?;
        let (digest, storage_ref) = state.blobs.put(&bytes, request.sha256.as_deref()).await?;
        let size =
            i64::try_from(bytes.len()).map_err(|_| ApiError::TooLarge(state.max_object_bytes))?;
        (digest, Some(storage_ref), size)
    } else {
        let digest = request
            .sha256
            .as_deref()
            .ok_or_else(|| ApiError::BadRequest("sha256 is required without content".into()))?;
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::BadRequest("invalid sha256".into()));
        }
        let size = request
            .size
            .ok_or_else(|| ApiError::BadRequest("size is required without content".into()))?;
        if size < 0 || size as u64 > state.max_object_bytes {
            return Err(ApiError::TooLarge(state.max_object_bytes));
        }
        if let Some(storage_ref) = request.storage_ref.as_deref()
            && !storage_ref.starts_with("external://")
            && !storage_ref.starts_with("ref://")
        {
            return Err(ApiError::BadRequest(
                "external storage_ref must use external:// or ref://".into(),
            ));
        }
        (
            digest.to_ascii_lowercase(),
            request.storage_ref.clone(),
            size,
        )
    };
    let object_id = format!("gcobj_{}", Uuid::new_v4().simple());
    let created_at = now();
    let expires_at = request
        .expires_at
        .or(Some(created_at + retention_seconds(retention)));
    let owner_id = request.owner_id.unwrap_or_else(|| actor(&headers));
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO gc_objects(id, kind, name, source_task_id, source_attempt_id, source_delegation_id, owner_id, project_id, scope, state, retention_class, sha256, size, mime, storage_ref, manifest_ref, legal_hold, created_at, expires_at, revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)")
        .bind(&object_id).bind(&request.kind).bind(&request.name)
        .bind(&request.source.task_id).bind(request.source.attempt).bind(&request.source.delegation_id)
        .bind(owner_id).bind(&request.project_id).bind(scope).bind(retention).bind(&digest).bind(size)
        .bind(request.mime.as_deref().unwrap_or("application/octet-stream"))
        .bind(storage_ref).bind(&request.manifest_ref)
        .bind(if request.legal_hold.unwrap_or(false) { 1 } else { 0 })
        .bind(created_at).bind(expires_at).execute(&mut *tx).await?;
    for reference in request.refs {
        if reference.ref_type.trim().is_empty() || reference.ref_id.trim().is_empty() {
            return Err(ApiError::BadRequest(
                "reference type and id are required".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO gc_refs(object_id, ref_type, ref_id, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(&object_id)
        .bind(reference.ref_type)
        .bind(reference.ref_id)
        .bind(created_at)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.registered', ?, ?, ?)")
        .bind(&object_id).bind(json!({"kind": request.kind, "retention": retention}).to_string())
        .bind(created_at).execute(&mut *tx).await?;
    tx.commit().await?;
    let row = sqlx::query("SELECT * FROM gc_objects WHERE id = ?")
        .bind(&object_id)
        .fetch_one(&state.db)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"ok": true, "data": object_from_row(&row)})),
    ))
}

async fn list_objects(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = if let Some(state_filter) = query.state {
        sqlx::query("SELECT * FROM gc_objects WHERE state = ? ORDER BY created_at DESC LIMIT ?")
            .bind(state_filter)
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT * FROM gc_objects ORDER BY created_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    };
    Ok(Json(
        json!({"ok": true, "data": {"objects": rows.iter().map(object_from_row).collect::<Vec<_>>()}}),
    ))
}

async fn get_object(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT * FROM gc_objects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("object not found".into()))?;
    Ok(Json(json!({"ok": true, "data": object_from_row(&row)})))
}

async fn ai_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let model = state
        .model
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("model integration is disabled".into()))?;
    let row = sqlx::query("SELECT * FROM gc_objects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("object not found".into()))?;
    let object = object_from_row(&row);
    let review = model.review(&object).await?;
    let review_id = format!("gcreview_{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO gc_ai_reviews(id, object_id, model, action, confidence, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(&review_id)
        .bind(&id)
        .bind(&model.model)
        .bind(&review.action)
        .bind(review.confidence)
        .bind(&review.reason)
        .bind(now())
        .execute(&state.db)
        .await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.ai_reviewed', ?, ?, ?)")
        .bind(&id)
        .bind(json!({"review_id": review_id, "model": model.model, "action": review.action, "confidence": review.confidence}).to_string())
        .bind(now())
        .execute(&state.db)
        .await?;
    Ok(Json(json!({
        "ok": true,
        "data": {
            "review_id": review_id,
            "object_id": id,
            "model": model.model,
            "review": review,
            "advisory_only": true
        }
    })))
}

async fn seal_object(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT state, storage_ref FROM gc_objects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("object not found".into()))?;
    if row.get::<String, _>("state") != "quarantined" {
        return Err(ApiError::Conflict("object is already sealed".into()));
    }
    if let Some(storage_ref) = row.get::<Option<String>, _>("storage_ref")
        && storage_ref.starts_with("cas://")
    {
        state.blobs.read(&storage_ref).await?;
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE gc_objects SET state = 'retained', revision = revision + 1 WHERE id = ? AND state = 'quarantined'")
        .bind(&id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.sealed', ?, '{}', ?)")
        .bind(&id).bind(now()).execute(&mut *tx).await?;
    tx.commit().await?;
    get_object(State(state), Path(id)).await
}

async fn get_content(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let row = sqlx::query("SELECT storage_ref, mime, name FROM gc_objects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("object not found".into()))?;
    let bytes = state
        .blobs
        .read(
            row.get::<Option<String>, _>("storage_ref")
                .as_deref()
                .unwrap_or(""),
        )
        .await?;
    let mime: String = row.get("mime");
    let name: String = row.get("name");
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        "content-type",
        HeaderValue::from_str(&mime)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    response.headers_mut().insert(
        "content-disposition",
        HeaderValue::from_str(&format!(
            "attachment; filename=\"{}\"",
            name.replace('"', "_")
        ))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    Ok(response)
}

async fn add_ref(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<RefRequest>,
) -> Result<StatusCode, ApiError> {
    if request.ref_type.trim().is_empty() || request.ref_id.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "reference type and id are required".into(),
        ));
    }
    let mut tx = state.db.begin().await?;
    if sqlx::query("SELECT 1 FROM gc_objects WHERE id = ?")
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await?
        .is_none()
    {
        return Err(ApiError::NotFound("object not found".into()));
    }
    sqlx::query("INSERT OR IGNORE INTO gc_refs(object_id, ref_type, ref_id, created_at) VALUES (?, ?, ?, ?)")
        .bind(&id).bind(request.ref_type).bind(request.ref_id).bind(now())
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_ref(
    State(state): State<AppState>,
    Path((id, ref_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM gc_refs WHERE object_id = ? AND ref_id = ?")
        .bind(id)
        .bind(ref_id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn tool_kind(kind: &str) -> bool {
    matches!(kind, "tool_bundle" | "skill" | "mcp" | "cli")
}

async fn create_promotion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(object_id): Path<String>,
    Json(request): Json<PromotionRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let actor_id = actor(&headers);
    let key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError::BadRequest("Idempotency-Key is required".into()))?;
    if !valid_scope(&request.scope) || request.scope == "task" {
        return Err(ApiError::BadRequest(
            "promotion scope must be user, project, or platform".into(),
        ));
    }
    if !valid_name(&request.name) || request.version.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "invalid promoted tool name or version".into(),
        ));
    }
    if request
        .target
        .as_deref()
        .is_some_and(|target| target != "local_tool_registry")
    {
        return Err(ApiError::BadRequest("unsupported promotion target".into()));
    }
    if request.scope == "project" && request.project_id.as_deref().unwrap_or("").is_empty() {
        return Err(ApiError::BadRequest(
            "project scope requires project_id".into(),
        ));
    }
    if let Some(existing) =
        sqlx::query("SELECT * FROM gc_promotions WHERE actor_id = ? AND idempotency_key = ?")
            .bind(&actor_id)
            .bind(key)
            .fetch_optional(&state.db)
            .await?
    {
        return Ok((
            StatusCode::OK,
            Json(json!({"ok": true, "data": promotion_from_row(&existing), "replayed": true})),
        ));
    }
    let object = sqlx::query("SELECT * FROM gc_objects WHERE id = ?")
        .bind(&object_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("object not found".into()))?;
    let kind: String = object.get("kind");
    let state_value: String = object.get("state");
    let object_revision: i64 = object.get("revision");
    if !tool_kind(&kind) {
        return Err(ApiError::Conflict(
            "only tool objects can be promoted".into(),
        ));
    }
    if !matches!(state_value.as_str(), "retained" | "eligible") {
        return Err(ApiError::Conflict(
            "object is not eligible for promotion".into(),
        ));
    }
    if object.get::<Option<String>, _>("storage_ref").is_none() {
        return Err(ApiError::Conflict(
            "tool promotion requires stored content".into(),
        ));
    }
    let promotion_id = format!("gcprom_{}", Uuid::new_v4().simple());
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO gc_promotions(id, object_id, target, scope, project_id, name, version, state, actor_id, idempotency_key, expected_object_revision, created_at, updated_at, revision) VALUES (?, ?, ?, ?, ?, ?, ?, 'approval_required', ?, ?, ?, ?, ?, 1)")
        .bind(&promotion_id).bind(&object_id).bind(request.target.as_deref().unwrap_or("local_tool_registry"))
        .bind(&request.scope).bind(&request.project_id).bind(&request.name).bind(&request.version)
        .bind(&actor_id).bind(key).bind(object_revision).bind(timestamp).bind(timestamp)
        .execute(&mut *tx).await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, promotion_id, payload_json, created_at) VALUES ('promotion.requested', ?, ?, ?, ?)")
        .bind(&object_id).bind(&promotion_id)
        .bind(json!({"scope": request.scope, "name": request.name, "version": request.version}).to_string())
        .bind(timestamp).execute(&mut *tx).await?;
    tx.commit().await?;
    let row = sqlx::query("SELECT * FROM gc_promotions WHERE id = ?")
        .bind(&promotion_id)
        .fetch_one(&state.db)
        .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"ok": true, "data": promotion_from_row(&row)})),
    ))
}

async fn get_promotion(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT * FROM gc_promotions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("promotion not found".into()))?;
    Ok(Json(json!({"ok": true, "data": promotion_from_row(&row)})))
}

async fn decide_promotion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, decision)): Path<(String, String)>,
    Json(request): Json<DecisionRequest>,
) -> Result<Json<Value>, ApiError> {
    if decision != "approve" && decision != "reject" {
        return Err(ApiError::BadRequest("unknown promotion decision".into()));
    }
    let row = sqlx::query("SELECT * FROM gc_promotions WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("promotion not found".into()))?;
    if row.get::<String, _>("state") != "approval_required" {
        return Err(ApiError::Conflict(
            "promotion is no longer awaiting approval".into(),
        ));
    }
    let revision: i64 = row.get("revision");
    if request
        .expected_revision
        .is_some_and(|expected| expected != revision)
    {
        return Err(ApiError::Conflict("promotion revision changed".into()));
    }
    let object_id: String = row.get("object_id");
    let timestamp = now();
    let approver = request.approved_by.unwrap_or_else(|| actor(&headers));
    let next_state = if decision == "approve" {
        "promoted"
    } else {
        "rejected"
    };
    let tool_ref = if decision == "approve" {
        Some(format!(
            "agent-gc://tools/{}/{}",
            row.get::<String, _>("name"),
            row.get::<String, _>("version")
        ))
    } else {
        None
    };
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE gc_promotions SET state = ?, tool_ref = ?, approved_by = ?, updated_at = ?, revision = revision + 1 WHERE id = ? AND state = 'approval_required'")
        .bind(next_state).bind(&tool_ref).bind(&approver).bind(timestamp).bind(&id).execute(&mut *tx).await?;
    if decision == "approve" {
        sqlx::query("UPDATE gc_objects SET state = 'promoted', expires_at = NULL, revision = revision + 1 WHERE id = ?")
            .bind(&object_id).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO gc_events(event_type, object_id, promotion_id, payload_json, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(if decision == "approve" { "promotion.approved" } else { "promotion.rejected" })
        .bind(&object_id).bind(&id).bind(json!({"approved_by": approver, "tool_ref": tool_ref}).to_string())
        .bind(timestamp).execute(&mut *tx).await?;
    tx.commit().await?;
    get_promotion(State(state), Path(id)).await
}

async fn rollback_promotion(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT object_id, state FROM gc_promotions WHERE id = ?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("promotion not found".into()))?;
    if row.get::<String, _>("state") != "promoted" {
        return Err(ApiError::Conflict(
            "only promoted tools can be rolled back".into(),
        ));
    }
    let object_id: String = row.get("object_id");
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE gc_promotions SET state = 'revoked', updated_at = ?, revision = revision + 1 WHERE id = ?")
        .bind(timestamp).bind(&id).execute(&mut *tx).await?;
    sqlx::query("UPDATE gc_objects SET state = 'retained', expires_at = ?, revision = revision + 1 WHERE id = ?")
        .bind(timestamp + retention_seconds("completed")).bind(&object_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, promotion_id, payload_json, created_at) VALUES ('promotion.revoked', ?, ?, '{}', ?)")
        .bind(&object_id).bind(&id).bind(timestamp).execute(&mut *tx).await?;
    tx.commit().await?;
    get_promotion(State(state), Path(id)).await
}

async fn sweep(
    State(state): State<AppState>,
    Json(request): Json<SweepRequest>,
) -> Result<impl IntoResponse, ApiError> {
    match request.mode.as_str() {
        "plan" => {
            let rows = sqlx::query("SELECT id FROM gc_objects WHERE state IN ('retained', 'eligible') AND legal_hold = 0 AND expires_at IS NOT NULL AND expires_at <= ? AND NOT EXISTS (SELECT 1 FROM gc_refs WHERE gc_refs.object_id = gc_objects.id) AND NOT EXISTS (SELECT 1 FROM gc_promotions WHERE gc_promotions.object_id = gc_objects.id AND gc_promotions.state = 'approval_required')")
                .bind(now()).fetch_all(&state.db).await?;
            let ids: Vec<String> = rows.into_iter().map(|row| row.get("id")).collect();
            let candidate_json =
                serde_json::to_string(&ids).map_err(|e| ApiError::Internal(e.to_string()))?;
            let digest = hex::encode(Sha256::digest(candidate_json.as_bytes()));
            let id = format!("gcsweep_{}", Uuid::new_v4().simple());
            let created_at = now();
            sqlx::query("INSERT INTO gc_sweeps(id, mode, state, policy_version, plan_digest, candidate_ids_json, created_at) VALUES (?, 'plan', 'planned', ?, ?, ?, ?)")
                .bind(&id).bind(request.policy_version.as_deref().unwrap_or("gc.v1")).bind(&digest)
                .bind(candidate_json).bind(created_at).execute(&state.db).await?;
            let row = sqlx::query("SELECT * FROM gc_sweeps WHERE id = ?")
                .bind(&id)
                .fetch_one(&state.db)
                .await?;
            Ok((
                StatusCode::CREATED,
                Json(json!({"ok": true, "data": sweep_from_row(&row, ids.len())})),
            ))
        }
        "apply" => {
            let plan_id = request
                .plan_id
                .ok_or_else(|| ApiError::BadRequest("plan_id is required".into()))?;
            let row = sqlx::query("SELECT * FROM gc_sweeps WHERE id = ?")
                .bind(&plan_id)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::NotFound("sweep plan not found".into()))?;
            if row.get::<String, _>("state") != "planned" {
                return Err(ApiError::Conflict("sweep plan is no longer pending".into()));
            }
            let ids: Vec<String> =
                serde_json::from_str(row.get::<String, _>("candidate_ids_json").as_str())
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
            let mut deleted = 0_i64;
            for id in &ids {
                let Some(object) = sqlx::query("SELECT state, legal_hold, expires_at, storage_ref FROM gc_objects WHERE id = ?")
                    .bind(id).fetch_optional(&state.db).await? else { continue };
                let state_value: String = object.get("state");
                let legal_hold: i64 = object.get("legal_hold");
                let expires_at: Option<i64> = object.get("expires_at");
                let refs: i64 =
                    sqlx::query("SELECT COUNT(*) AS count FROM gc_refs WHERE object_id = ?")
                        .bind(id)
                        .fetch_one(&state.db)
                        .await?
                        .get("count");
                let pending_promotions: i64 = sqlx::query("SELECT COUNT(*) AS count FROM gc_promotions WHERE object_id = ? AND state = 'approval_required'")
                    .bind(id)
                    .fetch_one(&state.db)
                    .await?
                    .get("count");
                let recovering = state_value == "purging";
                if !recovering
                    && (!matches!(state_value.as_str(), "retained" | "eligible")
                        || legal_hold != 0
                        || refs > 0
                        || pending_promotions > 0
                        || expires_at.map(|v| v > now()).unwrap_or(true))
                {
                    continue;
                }
                if !recovering {
                    let mut tx = state.db.begin().await?;
                    sqlx::query("UPDATE gc_objects SET state = 'purging', revision = revision + 1 WHERE id = ? AND state IN ('retained', 'eligible')")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.purge_started', ?, '{}', ?)")
                        .bind(id)
                        .bind(now())
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                }
                let storage_ref: Option<String> = object.get("storage_ref");
                let shared_count = if let Some(storage_ref) = storage_ref.as_deref() {
                    sqlx::query(
                        "SELECT COUNT(*) AS count FROM gc_objects WHERE storage_ref = ? AND state != 'deleted'",
                    )
                    .bind(storage_ref)
                    .fetch_one(&state.db)
                    .await?
                    .get::<i64, _>("count")
                } else {
                    0
                };
                if shared_count <= 1 {
                    state.blobs.remove(storage_ref.as_deref()).await?;
                }
                let mut tx = state.db.begin().await?;
                sqlx::query(
                    "UPDATE gc_objects SET state = 'deleted', revision = revision + 1 WHERE id = ?",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.deleted', ?, '{}', ?)")
                    .bind(id).bind(now()).execute(&mut *tx).await?;
                tx.commit().await?;
                deleted += 1;
            }
            sqlx::query("UPDATE gc_sweeps SET state = 'applied', deleted_count = ?, applied_at = ? WHERE id = ?")
                .bind(deleted).bind(now()).bind(&plan_id).execute(&state.db).await?;
            let result = sqlx::query("SELECT * FROM gc_sweeps WHERE id = ?")
                .bind(&plan_id)
                .fetch_one(&state.db)
                .await?;
            Ok((
                StatusCode::OK,
                Json(json!({"ok": true, "data": sweep_from_row(&result, ids.len())})),
            ))
        }
        _ => Err(ApiError::BadRequest("mode must be plan or apply".into())),
    }
}

fn path_sweep_from_row(row: &SqliteRow, candidate_count: usize) -> PathSweepView {
    PathSweepView {
        id: row.get("id"),
        root_path: row.get("root_path"),
        mode: row.get("mode"),
        state: row.get("state"),
        policy_version: row.get("policy_version"),
        cutoff_at: row.get("cutoff_at"),
        entry_type: row.get("entry_type"),
        depth: row.get::<i64, _>("depth") as usize,
        empty_only: row.get::<i64, _>("empty_only") != 0,
        plan_digest: row.get("plan_digest"),
        candidate_count,
        candidate_bytes: row.get::<i64, _>("candidate_bytes") as u64,
        deleted_count: row.get("deleted_count"),
        skipped_count: row.get("skipped_count"),
        created_at: row.get("created_at"),
        applied_at: row.get("applied_at"),
    }
}

fn cleanup_root(state: &AppState, value: &str) -> Result<PathBuf, ApiError> {
    let root = std::fs::canonicalize(value)
        .map_err(|err| ApiError::BadRequest(format!("cleanup root is unavailable: {err}")))?;
    if !root.is_dir() {
        return Err(ApiError::BadRequest(
            "cleanup root must be a directory".into(),
        ));
    }
    let blob_root =
        std::fs::canonicalize(&state.blobs.root).unwrap_or_else(|_| state.blobs.root.clone());
    if root == blob_root
        || root.starts_with(&blob_root)
        || blob_root.starts_with(&root)
        || !path_allowed(&root, &state.allowed_roots)
    {
        return Err(ApiError::BadRequest(
            "cleanup root is outside allowed roots or overlaps blob storage".into(),
        ));
    }
    Ok(root)
}

fn modified_seconds(metadata: &std::fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
        .map(|value| value.as_secs() as i64)
        .unwrap_or(0)
}

fn path_stats(path: &FsPath) -> Result<(i64, u64), ApiError> {
    let metadata = std::fs::symlink_metadata(path).map_err(ApiError::io)?;
    if !metadata.is_dir() {
        return Ok((modified_seconds(&metadata), metadata.len()));
    }
    let mut modified_at = modified_seconds(&metadata);
    let mut bytes = 0_u64;
    for entry in WalkDir::new(path).follow_links(false) {
        let entry = entry.map_err(|err| ApiError::Internal(err.to_string()))?;
        let metadata = entry
            .metadata()
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        modified_at = modified_at.max(modified_seconds(&metadata));
        if metadata.is_file() {
            bytes = bytes.saturating_add(metadata.len());
        }
    }
    Ok((modified_at, bytes))
}

async fn path_sweep(
    State(state): State<AppState>,
    Json(request): Json<PathSweepRequest>,
) -> Result<impl IntoResponse, ApiError> {
    match request.mode.as_str() {
        "plan" => {
            let root = cleanup_root(
                &state,
                request
                    .root_path
                    .as_deref()
                    .ok_or_else(|| ApiError::BadRequest("root_path is required".into()))?,
            )?;
            let entry_type = request.entry_type.as_deref().unwrap_or("directory");
            if !matches!(entry_type, "file" | "directory" | "both") {
                return Err(ApiError::BadRequest(
                    "entry_type must be file, directory, or both".into(),
                ));
            }
            let depth = request.depth.unwrap_or(1).clamp(1, 32);
            let empty_only = request.empty_only.unwrap_or(false);
            if empty_only && entry_type == "file" {
                return Err(ApiError::BadRequest(
                    "empty_only requires directory or both entry_type".into(),
                ));
            }
            let older_than = request
                .older_than_seconds
                .unwrap_or(30 * 24 * 60 * 60)
                .max(0);
            let cutoff_at = now().saturating_sub(older_than);
            let max_entries = request.max_entries.unwrap_or(10_000).clamp(1, 100_000);
            let mut candidates = Vec::new();
            for entry in WalkDir::new(&root)
                .follow_links(false)
                .min_depth(depth)
                .max_depth(depth)
            {
                let entry = entry.map_err(|err| ApiError::Internal(err.to_string()))?;
                let kind = if entry.file_type().is_dir() {
                    "directory"
                } else if entry.file_type().is_file() {
                    "file"
                } else {
                    continue;
                };
                if entry_type != "both" && entry_type != kind {
                    continue;
                }
                if empty_only
                    && kind == "directory"
                    && std::fs::read_dir(entry.path())
                        .map_err(ApiError::io)?
                        .next()
                        .is_some()
                {
                    continue;
                }
                let (modified_at, size) = path_stats(entry.path())?;
                if modified_at <= cutoff_at {
                    candidates.push(PathCandidate {
                        path: entry.path().to_string_lossy().to_string(),
                        kind: kind.to_string(),
                        size,
                        modified_at,
                    });
                    if candidates.len() >= max_entries {
                        break;
                    }
                }
            }
            candidates.sort_by(|left, right| left.path.cmp(&right.path));
            let candidate_json = serde_json::to_string(&candidates)
                .map_err(|err| ApiError::Internal(err.to_string()))?;
            let digest = hex::encode(Sha256::digest(candidate_json.as_bytes()));
            let id = format!("gcpath_{}", Uuid::new_v4().simple());
            let created_at = now();
            let candidate_bytes: u64 = candidates.iter().map(|candidate| candidate.size).sum();
            sqlx::query("INSERT INTO gc_path_sweeps(id, root_path, mode, state, policy_version, cutoff_at, entry_type, depth, empty_only, plan_digest, candidate_paths_json, candidate_count, candidate_bytes, created_at) VALUES (?, ?, 'plan', 'planned', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(&id)
                .bind(root.to_string_lossy().to_string())
                .bind(request.policy_version.as_deref().unwrap_or("gc.path.v1"))
                .bind(cutoff_at)
                .bind(entry_type)
                .bind(i64::try_from(depth).map_err(|_| ApiError::BadRequest("depth is too large".into()))?)
                .bind(if empty_only { 1_i64 } else { 0_i64 })
                .bind(&digest)
                .bind(candidate_json)
                .bind(i64::try_from(candidates.len()).map_err(|_| ApiError::Internal("candidate count overflow".into()))?)
                .bind(i64::try_from(candidate_bytes).map_err(|_| ApiError::Internal("candidate bytes overflow".into()))?)
                .bind(created_at)
                .execute(&state.db)
                .await?;
            sqlx::query("INSERT INTO gc_events(event_type, payload_json, created_at) VALUES ('path.sweep_planned', ?, ?)")
                .bind(json!({"sweep_id": id, "root_path": root, "candidate_count": candidates.len()}).to_string())
                .bind(created_at)
                .execute(&state.db)
                .await?;
            let row = sqlx::query("SELECT * FROM gc_path_sweeps WHERE id = ?")
                .bind(&id)
                .fetch_one(&state.db)
                .await?;
            Ok((
                StatusCode::CREATED,
                Json(
                    json!({"ok": true, "data": path_sweep_from_row(&row, candidates.len()), "candidates": candidates}),
                ),
            ))
        }
        "apply" => {
            let plan_id = request
                .plan_id
                .ok_or_else(|| ApiError::BadRequest("plan_id is required".into()))?;
            let row = sqlx::query("SELECT * FROM gc_path_sweeps WHERE id = ?")
                .bind(&plan_id)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::NotFound("path sweep plan not found".into()))?;
            if row.get::<String, _>("state") != "planned" {
                return Err(ApiError::Conflict(
                    "path sweep plan is no longer pending".into(),
                ));
            }
            let root = cleanup_root(&state, row.get::<String, _>("root_path").as_str())?;
            let cutoff_at: i64 = row.get("cutoff_at");
            let empty_only: bool = row.get::<i64, _>("empty_only") != 0;
            let candidates: Vec<PathCandidate> =
                serde_json::from_str(row.get::<String, _>("candidate_paths_json").as_str())
                    .map_err(|err| ApiError::Internal(err.to_string()))?;
            let mut deleted = 0_i64;
            let mut skipped = 0_i64;
            for candidate in &candidates {
                let path = PathBuf::from(&candidate.path);
                let Ok(canonical) = std::fs::canonicalize(&path) else {
                    skipped += 1;
                    continue;
                };
                if canonical == root
                    || !canonical.starts_with(&root)
                    || !path_allowed(&canonical, &state.allowed_roots)
                {
                    skipped += 1;
                    continue;
                }
                let Ok(metadata) = std::fs::symlink_metadata(&canonical) else {
                    skipped += 1;
                    continue;
                };
                let kind = if metadata.is_dir() {
                    "directory"
                } else if metadata.is_file() {
                    "file"
                } else {
                    "other"
                };
                if kind != candidate.kind {
                    skipped += 1;
                    continue;
                }
                if empty_only
                    && kind == "directory"
                    && std::fs::read_dir(&canonical)
                        .map_err(ApiError::io)?
                        .next()
                        .is_some()
                {
                    skipped += 1;
                    continue;
                }
                let Ok((modified_at, _)) = path_stats(&canonical) else {
                    skipped += 1;
                    continue;
                };
                if modified_at > cutoff_at {
                    skipped += 1;
                    continue;
                }
                let result = if kind == "directory" {
                    fs::remove_dir_all(&canonical).await
                } else {
                    fs::remove_file(&canonical).await
                };
                match result {
                    Ok(()) => deleted += 1,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => skipped += 1,
                    Err(err) => return Err(ApiError::io(err)),
                }
            }
            let applied_at = now();
            sqlx::query("UPDATE gc_path_sweeps SET state = 'applied', deleted_count = ?, skipped_count = ?, applied_at = ? WHERE id = ?")
                .bind(deleted)
                .bind(skipped)
                .bind(applied_at)
                .bind(&plan_id)
                .execute(&state.db)
                .await?;
            sqlx::query("INSERT INTO gc_events(event_type, payload_json, created_at) VALUES ('path.sweep_applied', ?, ?)")
                .bind(json!({"sweep_id": plan_id, "deleted_count": deleted, "skipped_count": skipped}).to_string())
                .bind(applied_at)
                .execute(&state.db)
                .await?;
            let result = sqlx::query("SELECT * FROM gc_path_sweeps WHERE id = ?")
                .bind(&plan_id)
                .fetch_one(&state.db)
                .await?;
            Ok((
                StatusCode::OK,
                Json(json!({"ok": true, "data": path_sweep_from_row(&result, candidates.len())})),
            ))
        }
        _ => Err(ApiError::BadRequest("mode must be plan or apply".into())),
    }
}

async fn get_path_sweep(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT * FROM gc_path_sweeps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("path sweep not found".into()))?;
    let candidates: Vec<PathCandidate> =
        serde_json::from_str(row.get::<String, _>("candidate_paths_json").as_str())
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "data": path_sweep_from_row(&row, candidates.len()),
        "candidates": candidates
    })))
}

async fn get_sweep(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT * FROM gc_sweeps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("sweep not found".into()))?;
    let ids: Vec<String> =
        serde_json::from_str(row.get::<String, _>("candidate_ids_json").as_str())
            .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(
        json!({"ok": true, "data": sweep_from_row(&row, ids.len())}),
    ))
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> Result<Json<Value>, ApiError> {
    let rows = sqlx::query("SELECT id, event_type, object_id, promotion_id, payload_json, created_at FROM gc_events WHERE id > ? ORDER BY id LIMIT ?")
        .bind(query.after.unwrap_or(0)).bind(query.limit.unwrap_or(100).clamp(1, 500))
        .fetch_all(&state.db).await?;
    let data: Vec<Value> = rows.into_iter().map(|row| {
        json!({
            "id": row.get::<i64, _>("id"),
            "event_type": row.get::<String, _>("event_type"),
            "object_id": row.get::<Option<String>, _>("object_id"),
            "promotion_id": row.get::<Option<String>, _>("promotion_id"),
            "payload": serde_json::from_str::<Value>(row.get::<String, _>("payload_json").as_str()).unwrap_or_else(|_| json!({})),
            "created_at": row.get::<i64, _>("created_at")
        })
    }).collect();
    Ok(Json(json!({"ok": true, "data": {"events": data}})))
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/__health", get(health))
        .route("/objects", post(register_object).get(list_objects))
        .route("/objects/{id}", get(get_object))
        .route("/objects/{id}/ai-review", post(ai_review))
        .route("/objects/{id}/content", get(get_content))
        .route("/objects/{id}/seal", post(seal_object))
        .route("/objects/{id}/refs", post(add_ref))
        .route(
            "/objects/{id}/refs/{ref_id}",
            axum::routing::delete(remove_ref),
        )
        .route("/objects/{id}/promotions", post(create_promotion))
        .route("/promotions/{id}", get(get_promotion))
        .route("/promotions/{id}/{decision}", post(decide_promotion))
        .route("/promotions/{id}/rollback", post(rollback_promotion))
        .route("/workspaces", post(create_workspace))
        .route("/workspaces/{id}", get(get_workspace))
        .route("/workspaces/{id}/scan", post(scan_workspace))
        .route("/workspaces/{id}/capture", post(capture_path))
        .route("/sweeps", post(sweep))
        .route("/sweeps/{id}", get(get_sweep))
        .route("/path-sweeps", post(path_sweep))
        .route("/path-sweeps/{id}", get(get_path_sweep))
        .route("/events", get(events))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn init_state() -> Result<AppState, ApiError> {
    let workspace = env::var("AGENT_GC_WORKSPACE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data/agent-gc"));
    fs::create_dir_all(&workspace).await.map_err(ApiError::io)?;
    let database_url = env::var("AGENT_GC_DATABASE_URL")
        .unwrap_or_else(|_| format!("sqlite://{}", workspace.join("agent-gc.db").display()));
    let options = SqliteConnectOptions::from_str(&database_url)
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .create_if_missing(true);
    let db = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    sqlx::migrate!("./migrations").run(&db).await?;
    let max_object_bytes = env::var("AGENT_GC_MAX_OBJECT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_BYTES);
    let blobs = BlobStore::new(workspace.join("blob-store"), max_object_bytes).await?;
    let model = match (
        env::var("AGENT_GC_MODEL_BASE_URL").ok(),
        env::var("AGENT_GC_MODEL_API_KEY").ok(),
    ) {
        (Some(base_url), Some(api_key))
            if !base_url.trim().is_empty() && !api_key.trim().is_empty() =>
        {
            let timeout_ms = env::var("AGENT_GC_MODEL_TIMEOUT_MS")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(60_000);
            Some(ModelClient {
                http: HttpClient::builder()
                    .timeout(Duration::from_millis(timeout_ms))
                    .build()
                    .map_err(|err| {
                        ApiError::Internal(format!("model client setup failed: {err}"))
                    })?,
                base_url: base_url.trim_end_matches('/').to_string(),
                api_key,
                model: env::var("AGENT_GC_MODEL_NAME").unwrap_or_else(|_| "gpt-6.3-astra".into()),
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            warn!("only one model setting is present, model review is disabled");
            None
        }
        _ => None,
    };
    let allowed_roots = env::var("AGENT_GC_ALLOWED_ROOTS")
        .unwrap_or_default()
        .split(';')
        .filter(|value| !value.trim().is_empty())
        .filter_map(|value| match std::fs::canonicalize(value) {
            Ok(path) if path.is_dir() => Some(path),
            _ => None,
        })
        .collect();
    let watch_interval_ms = env::var("AGENT_GC_WATCH_INTERVAL_MS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10_000);
    Ok(AppState {
        db,
        blobs,
        max_object_bytes,
        model,
        allowed_roots,
        watch_interval_ms,
    })
}

fn spawn_workspace_watcher(state: AppState) {
    if state.watch_interval_ms == 0 {
        return;
    }
    tokio::spawn(async move {
        let interval = Duration::from_millis(state.watch_interval_ms);
        loop {
            tokio::time::sleep(interval).await;
            let rows = match sqlx::query("SELECT * FROM gc_workspaces WHERE state = 'active' AND (expires_at IS NULL OR expires_at > ?)")
                .bind(now())
                .fetch_all(&state.db)
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    warn!(error = %err, "workspace watcher query failed");
                    continue;
                }
            };
            for row in rows {
                let workspace = workspace_from_row(&row);
                if let Err(err) = scan_workspace_once(
                    &state,
                    &workspace,
                    1000,
                    state.max_object_bytes.saturating_mul(4),
                )
                .await
                {
                    warn!(workspace_id = %workspace.id, error = %err, "workspace watcher scan failed");
                }
            }
        }
    });
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "agent_gc=info,tower_http=info".into()),
        )
        .init();
    let state = match init_state().await {
        Ok(state) => state,
        Err(err) => {
            error!(error = %err, "agent-gc startup failed");
            std::process::exit(1);
        }
    };
    spawn_workspace_watcher(state.clone());
    let bind = env::var("AGENT_GC_BIND").unwrap_or_else(|_| format!("127.0.0.1:{DEFAULT_PORT}"));
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(%bind, error = %err, "agent-gc bind failed");
            std::process::exit(1);
        }
    };
    info!(%bind, version = VERSION, "agent-gc listening");
    if let Err(err) = axum::serve(listener, build_router(state)).await {
        error!(error = %err, "agent-gc stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tempfile::TempDir;
    use tower::ServiceExt;

    async fn test_state() -> (AppState, TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let options = SqliteConnectOptions::from_str("sqlite::memory:")
            .expect("sqlite options")
            .create_if_missing(true);
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("database");
        sqlx::migrate!("./migrations")
            .run(&db)
            .await
            .expect("migrate");
        let blobs = BlobStore::new(dir.path().join("blob-store"), DEFAULT_MAX_BYTES)
            .await
            .expect("blob store");
        (
            AppState {
                db,
                blobs,
                max_object_bytes: DEFAULT_MAX_BYTES,
                model: None,
                allowed_roots: vec![],
                watch_interval_ms: 0,
            },
            dir,
        )
    }

    async fn body_json(response: Response) -> Value {
        serde_json::from_slice(
            &response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json")
    }

    #[tokio::test]
    async fn registers_seals_and_promotes_a_tool() {
        let (state, _dir) = test_state().await;
        let app = build_router(state);
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/objects")
            .header("x-agent-gc-actor", "alice")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "kind": "skill", "name": "repo-checker",
                    "content_base64": base64::engine::general_purpose::STANDARD.encode("hello")
                }))
                .expect("request"),
            ))
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("register");
        assert_eq!(response.status(), StatusCode::CREATED);
        let object_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("object id")
            .to_string();

        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/seal"))
                    .body(Body::empty())
                    .expect("seal request"),
            )
            .await
            .expect("seal");
        assert_eq!(response.status(), StatusCode::OK);

        let response = app.clone().oneshot(axum::http::Request::builder().method("POST")
            .uri(format!("/objects/{object_id}/promotions")).header("x-agent-gc-actor", "alice")
            .header("idempotency-key", "promote-1").header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json!({
                "scope": "project", "project_id": "project-1", "name": "repo-checker", "version": "0.1.0"
            })).expect("promotion request"))).expect("promotion request"))
            .await.expect("promotion");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let promotion_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("promotion id")
            .to_string();

        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/promotions/{promotion_id}/approve"))
                    .header("x-agent-gc-actor", "reviewer")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"expected_revision":1}"#))
                    .expect("approval request"),
            )
            .await
            .expect("approval");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["data"]["state"], "promoted");
        assert!(body["data"]["tool_ref"].as_str().is_some());
    }

    #[tokio::test]
    async fn sweep_deletes_expired_unreferenced_object() {
        let (state, _dir) = test_state().await;
        let app = build_router(state);
        let response = app.clone().oneshot(axum::http::Request::builder().method("POST").uri("/objects")
            .header("content-type", "application/json").body(Body::from(serde_json::to_vec(&json!({
                "kind": "cache", "name": "old-cache",
                "content_base64": base64::engine::general_purpose::STANDARD.encode("cache"),
                "expires_at": 0
            })).expect("request"))).expect("request")).await.expect("register");
        let object_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("object id")
            .to_string();
        let _ = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/seal"))
                    .body(Body::empty())
                    .expect("seal request"),
            )
            .await
            .expect("seal");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"mode":"plan"}"#))
                    .expect("plan request"),
            )
            .await
            .expect("plan");
        assert_eq!(response.status(), StatusCode::CREATED);
        let plan_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("plan id")
            .to_string();
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"mode":"apply", "plan_id": plan_id}))
                            .expect("apply request"),
                    ))
                    .expect("apply request"),
            )
            .await
            .expect("apply");
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/objects/{object_id}"))
                    .body(Body::empty())
                    .expect("get request"),
            )
            .await
            .expect("get");
        assert_eq!(body_json(response).await["data"]["state"], "deleted");
    }

    #[tokio::test]
    async fn pending_promotion_protects_expired_object() {
        let (state, _dir) = test_state().await;
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/objects")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "kind": "skill",
                            "name": "pending-skill",
                            "content_base64": base64::engine::general_purpose::STANDARD.encode("skill"),
                            "expires_at": 0
                        }))
                        .expect("request"),
                    ))
                    .expect("request"),
            )
            .await
            .expect("register");
        let object_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("object id")
            .to_string();
        app.clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/seal"))
                    .body(Body::empty())
                    .expect("seal request"),
            )
            .await
            .expect("seal");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/promotions"))
                    .header("idempotency-key", "pending-promotion")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "scope": "project",
                            "project_id": "project-1",
                            "name": "pending-skill",
                            "version": "0.1.0"
                        }))
                        .expect("promotion request"),
                    ))
                    .expect("promotion request"),
            )
            .await
            .expect("promotion");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"mode":"plan"}"#))
                    .expect("plan request"),
            )
            .await
            .expect("plan");
        assert_eq!(body_json(response).await["data"]["candidate_count"], 0);
    }

    #[tokio::test]
    async fn idempotency_and_references_protect_lifecycle() {
        let (state, _dir) = test_state().await;
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/objects")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "kind": "cache",
                            "name": "referenced-cache",
                            "content_base64": base64::engine::general_purpose::STANDARD.encode("cache"),
                            "expires_at": 0
                        }))
                        .expect("request"),
                    ))
                    .expect("request"),
            )
            .await
            .expect("register");
        let object_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("object id")
            .to_string();
        app.clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/seal"))
                    .body(Body::empty())
                    .expect("seal request"),
            )
            .await
            .expect("seal");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{object_id}/refs"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"ref_type":"goal","ref_id":"goal-1"}"#))
                    .expect("ref request"),
            )
            .await
            .expect("ref");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"mode":"plan"}"#))
                    .expect("plan request"),
            )
            .await
            .expect("plan");
        assert_eq!(body_json(response).await["data"]["candidate_count"], 0);
    }

    #[tokio::test]
    async fn shared_content_is_kept_for_a_live_object() {
        let (state, _dir) = test_state().await;
        let app = build_router(state);
        let content = base64::engine::general_purpose::STANDARD.encode("shared");
        let create = |expires_at: i64| {
            let content = content.clone();
            axum::http::Request::builder()
                .method("POST")
                .uri("/objects")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "kind": "cache",
                        "name": "shared-cache",
                        "content_base64": content,
                        "expires_at": expires_at
                    }))
                    .expect("request"),
                ))
                .expect("request")
        };
        let first = body_json(app.clone().oneshot(create(0)).await.expect("first")).await;
        let second = body_json(
            app.clone()
                .oneshot(create(now() + 3600))
                .await
                .expect("second"),
        )
        .await;
        let first_id = first["data"]["id"].as_str().expect("first id").to_string();
        let second_id = second["data"]["id"]
            .as_str()
            .expect("second id")
            .to_string();
        for id in [&first_id, &second_id] {
            app.clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri(format!("/objects/{id}/seal"))
                        .body(Body::empty())
                        .expect("seal request"),
                )
                .await
                .expect("seal");
        }
        let plan = body_json(
            app.clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/sweeps")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"mode":"plan"}"#))
                        .expect("plan request"),
                )
                .await
                .expect("plan"),
        )
        .await;
        let plan_id = plan["data"]["id"].as_str().expect("plan id");
        app.clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"mode":"apply", "plan_id": plan_id}))
                            .expect("apply request"),
                    ))
                    .expect("apply request"),
            )
            .await
            .expect("apply");
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/objects/{second_id}/content"))
                    .body(Body::empty())
                    .expect("content request"),
            )
            .await
            .expect("content");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn parses_fenced_model_review_without_trusting_unknown_values() {
        let review = parse_model_review(
            "```json\n{\"action\":\"review\",\"confidence\":1.2,\"reason\":\"needs provenance\",\"suggested_retention\":\"unknown\"}\n```",
        )
        .expect("review");
        assert_eq!(review.action, "review");
        assert_eq!(review.confidence, 1.0);
        assert_eq!(review.suggested_retention, None);
    }

    #[tokio::test]
    async fn workspace_scan_captures_nested_files() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("task-root");
        tokio::fs::create_dir_all(root.join("nested/child"))
            .await
            .expect("workspace");
        tokio::fs::write(root.join("nested/child/output.txt"), b"child output")
            .await
            .expect("output");
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/workspaces")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"root_path": root, "task_id": "task-1"}))
                            .expect("workspace request"),
                    ))
                    .expect("workspace request"),
            )
            .await
            .expect("workspace");
        assert_eq!(response.status(), StatusCode::CREATED);
        let workspace_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("workspace id")
            .to_string();
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/workspaces/{workspace_id}/scan"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"max_files":10}"#))
                    .expect("scan request"),
            )
            .await
            .expect("scan");
        assert_eq!(response.status(), StatusCode::OK);
        let scan = body_json(response).await;
        assert_eq!(scan["data"]["captured_objects"], 1);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/objects?limit=10")
                    .body(Body::empty())
                    .expect("objects request"),
            )
            .await
            .expect("objects");
        assert_eq!(
            body_json(response).await["data"]["objects"][0]["name"],
            "nested/child/output.txt"
        );
    }

    #[tokio::test]
    async fn path_sweep_plans_and_rechecks_dsh_history() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("dsh-sessions");
        std::fs::create_dir_all(root.join("old-session")).expect("session directory");
        std::fs::write(root.join("old-session").join("history.jsonl"), "history").expect("history");
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "mode": "plan",
                            "root_path": root,
                            "entry_type": "directory",
                            "depth": 1,
                            "older_than_seconds": 0
                        }))
                        .expect("path sweep plan"),
                    ))
                    .expect("path sweep plan"),
            )
            .await
            .expect("path sweep plan");
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        assert_eq!(body["data"]["candidate_count"], 1);
        let plan_id = body["data"]["id"].as_str().expect("plan id");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(root.join("old-session").join("new.txt"), "changed").expect("new history");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"mode": "apply", "plan_id": plan_id}))
                            .expect("path sweep apply"),
                    ))
                    .expect("path sweep apply"),
            )
            .await
            .expect("path sweep apply");
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_json(response).await;
        assert_eq!(body["data"]["deleted_count"], 0);
        assert_eq!(body["data"]["skipped_count"], 1);
        assert!(root.join("old-session").exists());

        std::fs::write(root.join("old.log"), "log").expect("log");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "mode": "plan",
                            "root_path": root,
                            "entry_type": "file",
                            "depth": 1,
                            "older_than_seconds": 0
                        }))
                        .expect("file plan"),
                    ))
                    .expect("file plan"),
            )
            .await
            .expect("file plan");
        let plan_id = body_json(response).await["data"]["id"]
            .as_str()
            .expect("file plan id")
            .to_string();
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"mode": "apply", "plan_id": plan_id}))
                            .expect("file apply"),
                    ))
                    .expect("file apply"),
            )
            .await
            .expect("file apply");
        assert_eq!(body_json(response).await["data"]["deleted_count"], 1);
        assert!(!root.join("old.log").exists());
    }

    #[tokio::test]
    async fn empty_only_path_sweep_does_not_select_nonempty_directories() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("dsh-groups");
        std::fs::create_dir_all(root.join("empty-group")).expect("empty group");
        std::fs::create_dir_all(root.join("active-group")).expect("active group");
        std::fs::write(root.join("active-group").join("session.jsonl"), "active")
            .expect("active session");
        let app = build_router(state);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "mode": "plan",
                            "root_path": root,
                            "entry_type": "directory",
                            "depth": 1,
                            "older_than_seconds": 0,
                            "empty_only": true
                        }))
                        .expect("empty plan"),
                    ))
                    .expect("empty plan"),
            )
            .await
            .expect("empty plan");
        let body = body_json(response).await;
        assert_eq!(body["data"]["candidate_count"], 1);
        assert!(
            body["candidates"][0]["path"]
                .as_str()
                .expect("candidate path")
                .ends_with("empty-group")
        );
        let plan_id = body["data"]["id"].as_str().expect("empty plan id");
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/path-sweeps")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"mode": "apply", "plan_id": plan_id}))
                            .expect("empty apply"),
                    ))
                    .expect("empty apply"),
            )
            .await
            .expect("empty apply");
        assert_eq!(body_json(response).await["data"]["deleted_count"], 1);
        assert!(!root.join("empty-group").exists());
        assert!(root.join("active-group").exists());
    }
}
