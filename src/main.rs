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
use clap::Parser;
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
use tracing::{info, warn};
use uuid::Uuid;
use walkdir::WalkDir;

mod cli;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PORT: u16 = 18086;
const DEFAULT_MAX_BYTES: u64 = 128 * 1024 * 1024;
const AI_DELETE_MIN_CONFIDENCE: f64 = 0.98;
const AI_PROMOTE_MIN_CONFIDENCE: f64 = 0.95;
const AI_MUTATION_MIN_CONFIDENCE: f64 = 0.80;

#[derive(Clone)]
struct AppState {
    db: SqlitePool,
    blobs: BlobStore,
    max_object_bytes: u64,
    model: Option<ModelClient>,
    allowed_roots: Vec<PathBuf>,
    workspace_excludes: Vec<String>,
    managed_paths: Vec<PathBuf>,
    delete_confidence: f64,
    promote_confidence: f64,
    watch_interval_ms: u64,
    ai_auto_promote: bool,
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

#[derive(Debug, Serialize, Clone)]
struct ModelActionDecision {
    action: String,
    confidence: f64,
    risk: String,
    reason: String,
    archive_retention: Option<String>,
    organization_name: Option<String>,
    organization_retention: Option<String>,
    promotion: Option<PromotionProposal>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct PromotionProposal {
    scope: String,
    project_id: Option<String>,
    name: String,
    version: String,
}

#[derive(Debug, Serialize, Clone)]
struct ActionSafetyFacts {
    references: i64,
    pending_promotions: i64,
    expired: bool,
    legal_hold: bool,
    object_state: String,
    tool_kind: bool,
}

#[derive(Debug, Serialize)]
struct AiActionView {
    id: String,
    object_id: String,
    model: String,
    action: String,
    confidence: f64,
    risk: String,
    reason: String,
    archive_retention: Option<String>,
    organization_name: Option<String>,
    organization_retention: Option<String>,
    promotion: Option<Value>,
    policy_version: String,
    state: String,
    expected_object_revision: i64,
    error: Option<String>,
    created_at: i64,
    updated_at: i64,
    applied_at: Option<i64>,
    revision: i64,
}

impl BlobStore {
    async fn new(root: PathBuf, max_bytes: u64) -> Result<Self, ApiError> {
        fs::create_dir_all(&root).await.map_err(ApiError::io)?;
        let root = fs::canonicalize(&root).await.map_err(ApiError::io)?;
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

#[derive(Debug, Deserialize, Default)]
struct LineageProcessInput {
    pid: i64,
    parent_pid: Option<i64>,
    started_at: Option<i64>,
    executable: Option<String>,
    command_line: Option<String>,
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LineageEventRequest {
    #[serde(alias = "event_type")]
    operation: String,
    #[serde(default)]
    path: Option<String>,
    related_path: Option<String>,
    file_id: Option<String>,
    sha256: Option<String>,
    size: Option<i64>,
    workspace_id: Option<String>,
    task_id: Option<String>,
    source: Option<String>,
    evidence: Option<Value>,
    process: Option<LineageProcessInput>,
}

#[derive(Debug, Deserialize)]
struct LineageScanRequest {
    root_path: String,
    workspace_id: Option<String>,
    task_id: Option<String>,
    max_files: Option<usize>,
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
struct LineageQuery {
    path: Option<String>,
    task_id: Option<String>,
    workspace_id: Option<String>,
    process_id: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AiActionPlanRequest {
    max_objects: Option<i64>,
    object_ids: Option<Vec<String>>,
    policy_version: Option<String>,
    auto_apply: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
struct AiActionApplyRequest {
    expected_revision: Option<i64>,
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
    workspace_id: Option<String>,
    source_path: Option<String>,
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
    model_gate: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct PathCandidate {
    path: String,
    kind: String,
    size: u64,
    modified_at: i64,
    #[serde(default)]
    model_action: Option<String>,
    #[serde(default)]
    model_confidence: Option<f64>,
    #[serde(default)]
    model_risk: Option<String>,
    #[serde(default)]
    model_reason: Option<String>,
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
    model_gate: bool,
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

    async fn propose_action(
        &self,
        object: &ObjectView,
        facts: &ActionSafetyFacts,
    ) -> Result<ModelActionDecision, ApiError> {
        let metadata = json!({
            "object": {
                "id": object.id,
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
                "manifest_ref": object.manifest_ref,
                "created_at": object.created_at,
                "expires_at": object.expires_at,
                "revision": object.revision,
                "workspace_id": object.workspace_id,
                "source_path": object.source_path
            },
            "safety_facts": facts
        });
        let system = "You propose one lifecycle action for an AI task artifact. Use only the supplied metadata and safety facts. Never invent contents or permissions. Return exactly one JSON object. action must be delete, archive, organize, promote, retain, or review. confidence must be 0 to 1. risk must be low, medium, or high. reason must be concise. archive_retention and organization_retention may be cache, failed, completed, candidate, or archived. organization_name must be a safe relative name without '..'. promotion must be an object with scope user, project, or platform, optional project_id, name, and version, or null. A delete proposal is only a recommendation and the server will enforce expiry, references, legal hold, pending promotion, risk, and confidence checks.";
        let response = self
            .http
            .post(format!("{}/v1/chat/completions", self.base_url))
            .bearer_auth(&self.api_key)
            .json(&json!({
                "model": self.model,
                "temperature": 0,
                "max_tokens": 500,
                "response_format": {"type": "json_object"},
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
        parse_model_action(content)
    }

    async fn propose_path_action(
        &self,
        candidate: &PathCandidate,
    ) -> Result<ModelActionDecision, ApiError> {
        let metadata = json!({
            "target_type": "filesystem_path",
            "path_name": FsPath::new(&candidate.path)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("unknown"),
            "kind": candidate.kind,
            "size": candidate.size,
            "modified_at": candidate.modified_at,
            "empty_only": candidate.kind == "directory" && candidate.size == 0
        });
        let system = "You review one bounded filesystem cleanup candidate. Use only the supplied path metadata. You do not have file contents or permission to execute anything. Return exactly one JSON object with action delete, retain, or review, confidence from 0 to 1, risk low, medium, or high, and a concise reason. Only a low-risk delete with confidence at least 0.98 is eligible for server-side deletion. Never invent that a path is disposable.";
        let response = self
            .http
            .post(format!("{}/v1/chat/completions", self.base_url))
            .bearer_auth(&self.api_key)
            .json(&json!({
                "model": self.model,
                "temperature": 0,
                "max_tokens": 300,
                "response_format": {"type": "json_object"},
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
        parse_model_action(content)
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

fn parse_model_action(content: &str) -> Result<ModelActionDecision, ApiError> {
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
        .ok_or_else(|| ApiError::Model("model action is missing".into()))?;
    let action = match action {
        "purge" => "delete",
        "keep" => "retain",
        value
            if matches!(
                value,
                "delete" | "archive" | "organize" | "promote" | "retain" | "review"
            ) =>
        {
            value
        }
        _ => return Err(ApiError::Model("model action is invalid".into())),
    };
    let confidence = value
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    let risk = value
        .get("risk")
        .and_then(Value::as_str)
        .filter(|value| matches!(*value, "low" | "medium" | "high"))
        .unwrap_or("high")
        .to_string();
    let reason = value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("no reason supplied")
        .chars()
        .take(2000)
        .collect::<String>();
    let valid_retention = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| {
                matches!(
                    *value,
                    "cache" | "failed" | "completed" | "candidate" | "archived"
                )
            })
            .map(str::to_string)
    };
    let organization_name = value
        .get("organization_name")
        .and_then(Value::as_str)
        .filter(|value| valid_name(value))
        .map(|value| value.chars().take(160).collect::<String>());
    let promotion = value.get("promotion").and_then(|value| {
        let scope = value.get("scope").and_then(Value::as_str)?;
        let name = value.get("name").and_then(Value::as_str)?;
        let version = value.get("version").and_then(Value::as_str)?;
        if !valid_scope(scope)
            || !valid_name(name)
            || version.trim().is_empty()
            || version.len() > 80
        {
            return None;
        }
        Some(PromotionProposal {
            scope: scope.to_string(),
            project_id: value
                .get("project_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            name: name.to_string(),
            version: version.to_string(),
        })
    });
    Ok(ModelActionDecision {
        action: action.to_string(),
        confidence,
        risk,
        reason,
        archive_retention: valid_retention("archive_retention"),
        organization_name,
        organization_retention: valid_retention("organization_retention"),
        promotion,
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
        workspace_id: row.get("workspace_id"),
        source_path: row.get("source_path"),
    }
}

fn ai_action_from_row(row: &SqliteRow) -> AiActionView {
    AiActionView {
        id: row.get("id"),
        object_id: row.get("object_id"),
        model: row.get("model"),
        action: row.get("action"),
        confidence: row.get("confidence"),
        risk: row.get("risk"),
        reason: row.get("reason"),
        archive_retention: row.get("archive_retention"),
        organization_name: row.get("organization_name"),
        organization_retention: row.get("organization_retention"),
        promotion: row
            .get::<Option<String>, _>("promotion_json")
            .and_then(|value| serde_json::from_str(&value).ok()),
        policy_version: row.get("policy_version"),
        state: row.get("state"),
        expected_object_revision: row.get("expected_object_revision"),
        error: row.get("error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        applied_at: row.get("applied_at"),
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

fn managed(state: &AppState, path: &FsPath) -> bool {
    state
        .managed_paths
        .iter()
        .any(|root| path.starts_with(root))
}

fn relative_name(root: &FsPath, path: &FsPath) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn sensitive_filename(path: &FsPath) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            matches!(
                name.as_str(),
                ".env" | ".netrc" | ".npmrc" | "id_rsa" | "id_ed25519"
            ) || name.starts_with(".env.")
                || name.ends_with(".pem")
                || name.ends_with(".key")
        })
}

fn skip_directory(path: &FsPath) -> bool {
    path.file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|name| {
            matches!(
                name,
                ".git"
                    | "target"
                    | "node_modules"
                    | "blob-store"
                    | ".agent-gc"
                    | "tool-center"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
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
    if managed(&state, &root) || !path_allowed(&root, &state.allowed_roots) {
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
    if managed(state, &canonical)
        || path_excluded(&root, &canonical, &state.workspace_excludes)
        || canonical
            .ancestors()
            .take_while(|p| *p != root)
            .any(skip_directory)
        || sensitive_filename(&canonical)
    {
        return Ok(None);
    }
    if metadata.len() > state.max_object_bytes {
        return Err(ApiError::TooLarge(state.max_object_bytes));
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
        if operation == "scan" {
            return Ok(None);
        }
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
    lineage_record_event(
        state,
        LineageEventRequest {
            operation: if operation == "scan" {
                "observe".into()
            } else {
                operation.into()
            },
            path: Some(source_path.clone()),
            related_path: None,
            file_id: None,
            sha256: Some(digest),
            size: i64::try_from(bytes.len()).ok(),
            workspace_id: Some(workspace.id.clone()),
            task_id: workspace.task_id.clone(),
            source: Some("workspace-capture".into()),
            evidence: Some(json!({"operation": operation})),
            process: None,
        },
    )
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

fn lineage_operation_valid(operation: &str) -> bool {
    matches!(
        operation,
        "observe"
            | "read"
            | "create"
            | "write"
            | "modify"
            | "delete"
            | "copy"
            | "derive"
            | "import"
            | "include"
            | "rename"
            | "process_spawn"
    )
}

fn lineage_path(value: &str, cwd: Option<&str>) -> Result<PathBuf, ApiError> {
    let input = PathBuf::from(value);
    let input = if input.is_absolute() {
        input
    } else if let Some(cwd) = cwd {
        PathBuf::from(cwd).join(input)
    } else {
        std::env::current_dir().map_err(ApiError::io)?.join(input)
    };
    match std::fs::canonicalize(&input) {
        Ok(path) => Ok(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::path::absolute(&input).map_err(ApiError::io)
        }
        Err(err) => Err(ApiError::io(err)),
    }
}

async fn lineage_validate_workspace(
    state: &AppState,
    workspace_id: Option<&str>,
) -> Result<(), ApiError> {
    if let Some(workspace_id) = workspace_id
        && sqlx::query("SELECT 1 FROM gc_workspaces WHERE id = ?")
            .bind(workspace_id)
            .fetch_optional(&state.db)
            .await?
            .is_none()
    {
        return Err(ApiError::BadRequest(
            "lineage workspace does not exist".into(),
        ));
    }
    Ok(())
}

async fn lineage_upsert_process(
    state: &AppState,
    process: &LineageProcessInput,
    workspace_id: Option<&str>,
    task_id: Option<&str>,
) -> Result<String, ApiError> {
    if process.pid <= 0 {
        return Err(ApiError::BadRequest("process pid must be positive".into()));
    }
    let observed = now();
    let started_at = process.started_at.unwrap_or(observed);
    let id = format!("gcproc_{}_{}", process.pid, started_at);
    sqlx::query("INSERT INTO gc_lineage_processes(id, pid, parent_pid, started_at, executable, command_line, cwd, task_id, workspace_id, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(pid, started_at) DO UPDATE SET parent_pid = COALESCE(excluded.parent_pid, gc_lineage_processes.parent_pid), executable = COALESCE(excluded.executable, gc_lineage_processes.executable), command_line = COALESCE(excluded.command_line, gc_lineage_processes.command_line), cwd = COALESCE(excluded.cwd, gc_lineage_processes.cwd), task_id = COALESCE(excluded.task_id, gc_lineage_processes.task_id), workspace_id = COALESCE(excluded.workspace_id, gc_lineage_processes.workspace_id), last_seen = excluded.last_seen")
        .bind(&id)
        .bind(process.pid)
        .bind(process.parent_pid)
        .bind(started_at)
        .bind(&process.executable)
        .bind(&process.command_line)
        .bind(&process.cwd)
        .bind(task_id)
        .bind(workspace_id)
        .bind(observed)
        .bind(observed)
        .execute(&state.db)
        .await?;
    Ok(id)
}

#[allow(clippy::too_many_arguments)]
async fn lineage_upsert_file(
    state: &AppState,
    path: &FsPath,
    file_id: Option<&str>,
    sha256: Option<&str>,
    size: Option<i64>,
    operation: &str,
    workspace_id: Option<&str>,
    task_id: Option<&str>,
) -> Result<(String, Option<String>), ApiError> {
    let canonical = path.to_string_lossy().to_string();
    let observed = now();
    let previous =
        sqlx::query("SELECT id, current_sha256 FROM gc_lineage_files WHERE canonical_path = ?")
            .bind(&canonical)
            .fetch_optional(&state.db)
            .await?;
    let (id, previous_sha256) = if let Some(row) = previous {
        let id: String = row.get("id");
        let previous_sha256 = row.get::<Option<String>, _>("current_sha256");
        sqlx::query("UPDATE gc_lineage_files SET display_path = ?, file_id = COALESCE(?, file_id), current_sha256 = COALESCE(?, current_sha256), current_size = COALESCE(?, current_size), workspace_id = COALESCE(?, workspace_id), task_id = COALESCE(?, task_id), last_seen = ?, deleted_at = CASE WHEN ? = 'delete' THEN ? ELSE NULL END, last_operation = ? WHERE id = ?")
            .bind(&canonical).bind(file_id).bind(sha256).bind(size).bind(workspace_id).bind(task_id)
            .bind(observed).bind(operation).bind(observed).bind(operation).bind(&id)
            .execute(&state.db).await?;
        (id, previous_sha256)
    } else {
        let id = format!("gcfile_{}", Uuid::new_v4().simple());
        sqlx::query("INSERT INTO gc_lineage_files(id, canonical_path, display_path, file_id, current_sha256, current_size, workspace_id, task_id, first_seen, last_seen, deleted_at, last_operation) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&id).bind(&canonical).bind(&canonical).bind(file_id).bind(sha256).bind(size)
            .bind(workspace_id).bind(task_id).bind(observed).bind(observed)
            .bind(if operation == "delete" { Some(observed) } else { None }).bind(operation)
            .execute(&state.db).await?;
        (id, None)
    };
    if let (Some(sha256), Some(size)) = (sha256, size) {
        let content_id = format!(
            "gccontent_{}",
            hex::encode(Sha256::digest(sha256.as_bytes()))
        );
        sqlx::query("INSERT INTO gc_lineage_contents(id, sha256, size, first_seen, last_seen) VALUES (?, ?, ?, ?, ?) ON CONFLICT(sha256, size) DO UPDATE SET last_seen = excluded.last_seen")
            .bind(&content_id).bind(sha256).bind(size).bind(observed).bind(observed)
            .execute(&state.db).await?;
        insert_lineage_edge(
            state,
            "file",
            &id,
            "content",
            &content_id,
            "contains",
            None,
            None,
            1.0,
            json!({"sha256": sha256}),
        )
        .await?;
    }
    Ok((id, previous_sha256))
}

#[allow(clippy::too_many_arguments)]
async fn insert_lineage_edge(
    state: &AppState,
    from_kind: &str,
    from_id: &str,
    to_kind: &str,
    to_id: &str,
    relation: &str,
    process_id: Option<&str>,
    event_id: Option<&str>,
    confidence: f64,
    evidence: Value,
) -> Result<(), ApiError> {
    let edge_key = format!(
        "{from_kind}\0{from_id}\0{to_kind}\0{to_id}\0{relation}\0{}",
        process_id.unwrap_or_default()
    );
    let edge_id = format!(
        "gcedge_{}",
        hex::encode(Sha256::digest(edge_key.as_bytes()))
    );
    sqlx::query("INSERT OR IGNORE INTO gc_lineage_edges(id, from_kind, from_id, to_kind, to_id, relation, process_id, event_id, confidence, evidence_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(edge_id).bind(from_kind).bind(from_id).bind(to_kind).bind(to_id)
        .bind(relation).bind(process_id).bind(event_id).bind(confidence.clamp(0.0, 1.0)).bind(evidence.to_string()).bind(now())
        .execute(&state.db).await?;
    Ok(())
}

async fn lineage_record_event(
    state: &AppState,
    request: LineageEventRequest,
) -> Result<Value, ApiError> {
    if !lineage_operation_valid(&request.operation) {
        return Err(ApiError::BadRequest("unsupported lineage operation".into()));
    }
    lineage_validate_workspace(state, request.workspace_id.as_deref()).await?;
    let cwd = request
        .process
        .as_ref()
        .and_then(|process| process.cwd.as_deref());
    let path = request
        .path
        .as_deref()
        .map(|path| lineage_path(path, cwd))
        .transpose()?;
    if path.is_none() && request.operation != "process_spawn" {
        return Err(ApiError::BadRequest(
            "lineage path is required for this operation".into(),
        ));
    }
    if let Some(path) = path.as_ref()
        && (managed(state, path) || !path_allowed(path, &state.allowed_roots))
    {
        return Err(ApiError::BadRequest(
            "lineage path is outside allowed roots".into(),
        ));
    }
    let related = request
        .related_path
        .as_deref()
        .map(|path| lineage_path(path, cwd))
        .transpose()?;
    if let Some(related) = related.as_ref()
        && (managed(state, related) || !path_allowed(related, &state.allowed_roots))
    {
        return Err(ApiError::BadRequest(
            "lineage related path is outside allowed roots".into(),
        ));
    }
    if path.is_none() && related.is_some() {
        return Err(ApiError::BadRequest(
            "related_path requires a file path".into(),
        ));
    }
    let process_id = if let Some(process) = request.process.as_ref() {
        Some(
            lineage_upsert_process(
                state,
                process,
                request.workspace_id.as_deref(),
                request.task_id.as_deref(),
            )
            .await?,
        )
    } else {
        None
    };
    let (file_id, previous_sha256) = if let Some(path) = path.as_ref() {
        let (file_id, previous_sha256) = lineage_upsert_file(
            state,
            path,
            request.file_id.as_deref(),
            request.sha256.as_deref(),
            request.size,
            &request.operation,
            request.workspace_id.as_deref(),
            request.task_id.as_deref(),
        )
        .await?;
        (Some(file_id), previous_sha256)
    } else {
        (None, None)
    };
    let event_id = format!("gclineage_{}", Uuid::new_v4().simple());
    let evidence = request.evidence.unwrap_or_else(|| json!({}));
    sqlx::query("INSERT INTO gc_lineage_events(id, operation, canonical_path, related_path, file_id, sha256, size, previous_sha256, process_id, workspace_id, task_id, source, evidence_json, observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&event_id).bind(&request.operation).bind(path.as_ref().map(|path| path.to_string_lossy().to_string())).bind(related.as_ref().map(|path| path.to_string_lossy().to_string()))
        .bind(file_id.as_deref()).bind(request.sha256.as_deref()).bind(request.size).bind(&previous_sha256).bind(process_id.as_deref())
        .bind(request.workspace_id.as_deref()).bind(request.task_id.as_deref()).bind(request.source.as_deref().unwrap_or("runner"))
        .bind(evidence.to_string()).bind(now()).execute(&state.db).await?;
    if let Some(process_id) = process_id.as_deref() {
        if let Some(file_id) = file_id.as_deref() {
            insert_lineage_edge(
                state,
                "process",
                process_id,
                "file",
                file_id,
                &request.operation,
                Some(process_id),
                Some(&event_id),
                1.0,
                json!({"source": request.source.as_deref().unwrap_or("runner")}),
            )
            .await?;
        }
        if let Some(parent_pid) = request
            .process
            .as_ref()
            .and_then(|process| process.parent_pid)
            && let Some(parent_id) = sqlx::query_scalar::<_, String>(
                "SELECT id FROM gc_lineage_processes WHERE pid = ? ORDER BY last_seen DESC LIMIT 1",
            )
            .bind(parent_pid)
            .fetch_optional(&state.db)
            .await?
        {
            insert_lineage_edge(
                state,
                "process",
                &parent_id,
                "process",
                process_id,
                "spawned",
                None,
                Some(&event_id),
                1.0,
                json!({"parent_pid": parent_pid}),
            )
            .await?;
        }
    }
    if let Some(related) = related {
        let file_id = file_id
            .as_deref()
            .ok_or_else(|| ApiError::BadRequest("related_path requires a file path".into()))?;
        let (related_id, _) = lineage_upsert_file(
            state,
            &related,
            None,
            None,
            None,
            "observe",
            request.workspace_id.as_deref(),
            request.task_id.as_deref(),
        )
        .await?;
        let relation = match request.operation.as_str() {
            "copy" => "copied_to",
            "rename" => "moved_to",
            _ => "derived_to",
        };
        insert_lineage_edge(
            state,
            "file",
            &related_id,
            "file",
            file_id,
            relation,
            process_id.as_deref(),
            Some(&event_id),
            if request.operation == "copy" {
                0.98
            } else {
                0.9
            },
            json!({"operation": request.operation}),
        )
        .await?;
    }
    if let (Some(sha256), Some(file_id)) = (request.sha256.as_deref(), file_id.as_deref()) {
        for row in sqlx::query(
            "SELECT id FROM gc_lineage_files WHERE current_sha256 = ? AND id != ? LIMIT 100",
        )
        .bind(sha256)
        .bind(file_id)
        .fetch_all(&state.db)
        .await?
        {
            let other_id: String = row.get("id");
            insert_lineage_edge(
                state,
                "file",
                &other_id,
                "file",
                file_id,
                "same_content",
                process_id.as_deref(),
                Some(&event_id),
                0.99,
                json!({"sha256": sha256}),
            )
            .await?;
        }
    }
    Ok(
        json!({"event_id": event_id, "file_id": file_id, "process_id": process_id, "path": path, "previous_sha256": previous_sha256}),
    )
}

async fn lineage_event(
    State(state): State<AppState>,
    Json(request): Json<LineageEventRequest>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({"ok": true, "data": lineage_record_event(&state, request).await?}),
    ))
}

async fn scan_workspace_once(
    state: &AppState,
    workspace: &WorkspaceView,
    max_files: usize,
    max_bytes: u64,
) -> Result<ScanView, ApiError> {
    let root = PathBuf::from(&workspace.root_path);
    if std::fs::canonicalize(&root).map_err(ApiError::io)? != root
        || !path_allowed(&root, &state.allowed_roots)
        || managed(state, &root)
    {
        return Err(ApiError::BadRequest(
            "workspace root has changed or is excluded".into(),
        ));
    }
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
            entry.depth() == 0
                || !(entry.file_type().is_dir()
                    && (managed(state, entry.path())
                        || skip_directory(entry.path())
                        || path_excluded(&root, entry.path(), &state.workspace_excludes)))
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
        if managed(state, entry.path())
            || sensitive_filename(entry.path())
            || path_excluded(&root, entry.path(), &state.workspace_excludes)
        {
            continue;
        }
        result.scanned_files += 1;
        let Ok(metadata) = entry.metadata() else {
            result.skipped_files += 1;
            continue;
        };
        if metadata.len() > max_bytes - result.total_bytes
            || metadata.len() > state.max_object_bytes
        {
            result.skipped_files += 1;
            continue;
        }
        result.total_bytes += metadata.len();
        match capture_existing_file(state, workspace, entry.path(), "scan", None).await {
            Ok(Some(_)) => result.captured_objects += 1,
            Ok(None) => result.skipped_files += 1,
            Err(err) => return Err(err),
        }
    }
    sqlx::query("UPDATE gc_workspaces SET last_scan_at = ?, revision = revision + 1 WHERE id = ?")
        .bind(now())
        .bind(&workspace.id)
        .execute(&state.db)
        .await?;
    Ok(result)
}

async fn lineage_scan(
    State(state): State<AppState>,
    Json(request): Json<LineageScanRequest>,
) -> Result<Json<Value>, ApiError> {
    let root = lineage_path(&request.root_path, None)?;
    if !root.is_dir() || managed(&state, &root) || !path_allowed(&root, &state.allowed_roots) {
        return Err(ApiError::BadRequest(
            "lineage root is outside allowed roots".into(),
        ));
    }
    let max_files = request.max_files.unwrap_or(5000).clamp(1, 100_000);
    let max_bytes = request
        .max_bytes
        .unwrap_or(state.max_object_bytes.saturating_mul(8));
    let mut scanned = 0usize;
    let mut observed = 0usize;
    let mut skipped = 0usize;
    let mut bytes = 0u64;
    for entry in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0
                || !(entry.file_type().is_dir()
                    && (skip_directory(entry.path()) || managed(&state, entry.path())))
        })
    {
        if scanned >= max_files {
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if !entry.file_type().is_file()
            || sensitive_filename(entry.path())
            || managed(&state, entry.path())
        {
            continue;
        }
        scanned += 1;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if metadata.len() > max_bytes.saturating_sub(bytes) {
            skipped += 1;
            continue;
        }
        bytes += metadata.len();
        let sha256 = if metadata.len() <= state.max_object_bytes {
            Some(hex::encode(Sha256::digest(
                fs::read(entry.path()).await.map_err(ApiError::io)?,
            )))
        } else {
            None
        };
        let result = lineage_record_event(
            &state,
            LineageEventRequest {
                operation: "observe".into(),
                path: Some(entry.path().to_string_lossy().to_string()),
                related_path: None,
                file_id: None,
                sha256,
                size: i64::try_from(metadata.len()).ok(),
                workspace_id: request.workspace_id.clone(),
                task_id: request.task_id.clone(),
                source: Some("snapshot".into()),
                evidence: Some(json!({"root": root})),
                process: None,
            },
        )
        .await;
        match result {
            Ok(_) => observed += 1,
            Err(_) => skipped += 1,
        }
    }
    Ok(Json(
        json!({"ok": true, "data": {"root": root, "scanned_files": scanned, "observed_files": observed, "skipped_files": skipped, "total_bytes": bytes}}),
    ))
}

async fn lineage_graph(
    State(state): State<AppState>,
    Query(query): Query<LineageQuery>,
) -> Result<Json<Value>, ApiError> {
    let path = query
        .path
        .as_deref()
        .map(|path| lineage_path(path, None))
        .transpose()?
        .map(|path| path.to_string_lossy().to_string());
    let limit = query.limit.unwrap_or(500).clamp(1, 5000);
    let files = sqlx::query("SELECT id, canonical_path, display_path, file_id, current_sha256, current_size, workspace_id, task_id, first_seen, last_seen, deleted_at, last_operation FROM gc_lineage_files WHERE (? IS NULL OR canonical_path = ?) AND (? IS NULL OR task_id = ?) AND (? IS NULL OR workspace_id = ?) ORDER BY last_seen DESC LIMIT ?")
        .bind(&path).bind(&path).bind(&query.task_id).bind(&query.task_id).bind(&query.workspace_id).bind(&query.workspace_id)
        .bind(limit).fetch_all(&state.db).await
        .map_err(|err| ApiError::Internal(format!("lineage graph files query: {err}")))?;
    let processes = sqlx::query("SELECT id, pid, parent_pid, started_at, executable, command_line, cwd, task_id, workspace_id, first_seen, last_seen FROM gc_lineage_processes WHERE (? IS NULL OR id = ?) AND (? IS NULL OR task_id = ?) AND (? IS NULL OR workspace_id = ?) ORDER BY last_seen DESC LIMIT ?")
        .bind(&query.process_id).bind(&query.process_id).bind(&query.task_id).bind(&query.task_id).bind(&query.workspace_id).bind(&query.workspace_id).bind(limit).fetch_all(&state.db).await
        .map_err(|err| ApiError::Internal(format!("lineage graph processes query: {err}")))?;
    let edges = sqlx::query("SELECT e.id, e.from_kind, e.from_id, e.to_kind, e.to_id, e.relation, e.process_id, e.event_id, e.confidence, e.evidence_json, e.created_at FROM gc_lineage_edges e WHERE (? IS NULL OR e.from_id IN (SELECT id FROM gc_lineage_files WHERE canonical_path = ?) OR e.to_id IN (SELECT id FROM gc_lineage_files WHERE canonical_path = ?)) AND (? IS NULL OR e.from_id IN (SELECT id FROM gc_lineage_processes WHERE task_id = ?) OR e.to_id IN (SELECT id FROM gc_lineage_processes WHERE task_id = ?) OR e.from_id IN (SELECT id FROM gc_lineage_files WHERE task_id = ?) OR e.to_id IN (SELECT id FROM gc_lineage_files WHERE task_id = ?)) AND (? IS NULL OR e.from_id IN (SELECT id FROM gc_lineage_processes WHERE workspace_id = ?) OR e.to_id IN (SELECT id FROM gc_lineage_processes WHERE workspace_id = ?) OR e.from_id IN (SELECT id FROM gc_lineage_files WHERE workspace_id = ?) OR e.to_id IN (SELECT id FROM gc_lineage_files WHERE workspace_id = ?)) AND (? IS NULL OR e.process_id = ? OR e.from_id = ? OR e.to_id = ?) ORDER BY e.created_at DESC LIMIT ?")
        .bind(&path).bind(&path).bind(&path)
        .bind(&query.task_id).bind(&query.task_id).bind(&query.task_id).bind(&query.task_id).bind(&query.task_id)
        .bind(&query.workspace_id).bind(&query.workspace_id).bind(&query.workspace_id).bind(&query.workspace_id).bind(&query.workspace_id)
        .bind(&query.process_id).bind(&query.process_id).bind(&query.process_id).bind(&query.process_id).bind(limit).fetch_all(&state.db).await
        .map_err(|err| ApiError::Internal(format!("lineage graph edges query: {err}")))?;
    let files_json = files.iter().map(|row| json!({
        "id": row.get::<String, _>("id"), "path": row.get::<String, _>("canonical_path"), "sha256": row.get::<Option<String>, _>("current_sha256"),
        "size": row.get::<Option<i64>, _>("current_size"), "workspace_id": row.get::<Option<String>, _>("workspace_id"), "task_id": row.get::<Option<String>, _>("task_id"),
        "first_seen": row.get::<i64, _>("first_seen"), "last_seen": row.get::<i64, _>("last_seen"), "deleted_at": row.get::<Option<i64>, _>("deleted_at"), "last_operation": row.get::<String, _>("last_operation")
    })).collect::<Vec<_>>();
    let processes_json = processes.iter().map(|row| json!({
        "id": row.get::<String, _>("id"), "pid": row.get::<i64, _>("pid"), "parent_pid": row.get::<Option<i64>, _>("parent_pid"),
        "started_at": row.get::<i64, _>("started_at"), "executable": row.get::<Option<String>, _>("executable"), "command_line": row.get::<Option<String>, _>("command_line"),
        "cwd": row.get::<Option<String>, _>("cwd"), "task_id": row.get::<Option<String>, _>("task_id"), "workspace_id": row.get::<Option<String>, _>("workspace_id"),
        "first_seen": row.get::<i64, _>("first_seen"), "last_seen": row.get::<i64, _>("last_seen")
    })).collect::<Vec<_>>();
    let edges_json = edges.iter().map(|row| json!({
        "id": row.get::<String, _>("id"), "from_kind": row.get::<String, _>("from_kind"), "from_id": row.get::<String, _>("from_id"),
        "to_kind": row.get::<String, _>("to_kind"), "to_id": row.get::<String, _>("to_id"), "relation": row.get::<String, _>("relation"),
        "process_id": row.get::<Option<String>, _>("process_id"), "event_id": row.get::<Option<String>, _>("event_id"), "confidence": row.get::<f64, _>("confidence"),
        "evidence": serde_json::from_str::<Value>(&row.get::<String, _>("evidence_json")).unwrap_or_else(|_| json!({})), "created_at": row.get::<i64, _>("created_at")
    })).collect::<Vec<_>>();
    Ok(Json(
        json!({"ok": true, "data": {"files": files_json, "processes": processes_json, "edges": edges_json}}),
    ))
}

async fn lineage_events(
    State(state): State<AppState>,
    Query(query): Query<LineageQuery>,
) -> Result<Json<Value>, ApiError> {
    let path = query
        .path
        .as_deref()
        .map(|path| lineage_path(path, None))
        .transpose()?
        .map(|path| path.to_string_lossy().to_string());
    let limit = query.limit.unwrap_or(500).clamp(1, 5000);
    let rows = sqlx::query("SELECT id, operation, canonical_path, related_path, file_id, sha256, size, previous_sha256, process_id, workspace_id, task_id, source, evidence_json, observed_at FROM gc_lineage_events WHERE (? IS NULL OR canonical_path = ? OR related_path = ?) AND (? IS NULL OR task_id = ?) AND (? IS NULL OR workspace_id = ?) AND (? IS NULL OR process_id = ?) ORDER BY observed_at DESC LIMIT ?")
        .bind(&path).bind(&path).bind(&path).bind(&query.task_id).bind(&query.task_id).bind(&query.workspace_id).bind(&query.workspace_id).bind(&query.process_id).bind(limit).fetch_all(&state.db).await?;
    let events = rows.iter().map(|row| json!({
        "id": row.get::<String, _>("id"), "operation": row.get::<String, _>("operation"), "path": row.get::<Option<String>, _>("canonical_path"), "related_path": row.get::<Option<String>, _>("related_path"),
        "file_id": row.get::<Option<String>, _>("file_id"), "sha256": row.get::<Option<String>, _>("sha256"), "size": row.get::<Option<i64>, _>("size"), "previous_sha256": row.get::<Option<String>, _>("previous_sha256"),
        "process_id": row.get::<Option<String>, _>("process_id"), "workspace_id": row.get::<Option<String>, _>("workspace_id"), "task_id": row.get::<Option<String>, _>("task_id"), "source": row.get::<String, _>("source"),
        "evidence": serde_json::from_str::<Value>(&row.get::<String, _>("evidence_json")).unwrap_or_else(|_| json!({})), "observed_at": row.get::<i64, _>("observed_at")
    })).collect::<Vec<_>>();
    Ok(Json(json!({"ok": true, "data": {"events": events}})))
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
        "capabilities": ["artifact-lifecycle", "tool-promotion", "sweep-preview", "workspace-scan", "path-capture", "lineage-graph", "process-call-chain", "model-actions"],
        "model_review": state.model.is_some(),
        "model_actions": state.model.is_some(),
        "model_name": state.model.as_ref().map(|model| model.model.clone()),
        "ai_auto_promote": state.ai_auto_promote,
        "routes": ["/objects", "/workspaces", "/promotions", "/ai-actions", "/sweeps", "/events"]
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

async fn action_safety_facts(
    state: &AppState,
    object: &ObjectView,
) -> Result<ActionSafetyFacts, ApiError> {
    let references: i64 = sqlx::query("SELECT COUNT(*) AS count FROM gc_refs WHERE object_id = ?")
        .bind(&object.id)
        .fetch_one(&state.db)
        .await?
        .get("count");
    let pending_promotions: i64 = sqlx::query(
        "SELECT COUNT(*) AS count FROM gc_promotions WHERE object_id = ? AND state = 'approval_required'",
    )
    .bind(&object.id)
    .fetch_one(&state.db)
    .await?
    .get("count");
    Ok(ActionSafetyFacts {
        references,
        pending_promotions,
        expired: object
            .expires_at
            .map(|value| value <= now())
            .unwrap_or(false),
        legal_hold: object.legal_hold,
        object_state: object.state.clone(),
        tool_kind: tool_kind(&object.kind),
    })
}

fn path_excluded(root: &FsPath, path: &FsPath, excludes: &[String]) -> bool {
    let relative = relative_name(root, path);
    excludes.iter().any(|pattern| {
        let pattern = pattern.trim_matches('/');
        if let Some(prefix) = pattern.strip_suffix("/**") {
            relative == prefix || relative.starts_with(&format!("{prefix}/"))
        } else {
            relative == pattern
        }
    })
}

async fn finish_ai_action(
    state: &AppState,
    id: &str,
    next_state: &str,
    error: Option<&str>,
) -> Result<AiActionView, ApiError> {
    let timestamp = now();
    let row = sqlx::query("SELECT object_id FROM gc_ai_actions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("AI action not found".into()))?;
    let object_id: String = row.get("object_id");
    sqlx::query("UPDATE gc_ai_actions SET state = ?, error = ?, updated_at = ?, applied_at = ?, revision = revision + 1 WHERE id = ? AND state = 'proposed'")
        .bind(next_state)
        .bind(error)
        .bind(timestamp)
        .bind(if next_state == "applied" { Some(timestamp) } else { None })
        .bind(id)
        .execute(&state.db)
        .await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES (?, ?, ?, ?)")
        .bind(format!("ai_action.{next_state}"))
        .bind(&object_id)
        .bind(json!({"action_id": id, "error": error}).to_string())
        .bind(timestamp)
        .execute(&state.db)
        .await?;
    let row = sqlx::query("SELECT * FROM gc_ai_actions WHERE id = ?")
        .bind(id)
        .fetch_one(&state.db)
        .await?;
    Ok(ai_action_from_row(&row))
}

async fn create_ai_promotion(
    state: &AppState,
    action_id: &str,
    action: &AiActionView,
    object: &ObjectView,
    proposal: &PromotionProposal,
) -> Result<Value, ApiError> {
    if proposal.scope == "project" && proposal.project_id.as_deref().unwrap_or("").is_empty() {
        return Err(ApiError::BadRequest(
            "project promotion requires project_id".into(),
        ));
    }
    let actor_id = format!("model:{}", action.model);
    let idempotency_key = format!("ai-action:{action_id}");
    if let Some(row) =
        sqlx::query("SELECT * FROM gc_promotions WHERE actor_id = ? AND idempotency_key = ?")
            .bind(&actor_id)
            .bind(&idempotency_key)
            .fetch_optional(&state.db)
            .await?
    {
        return Ok(json!(promotion_from_row(&row)));
    }
    let promotion_id = format!("gcprom_{}", Uuid::new_v4().simple());
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO gc_promotions(id, object_id, target, scope, project_id, name, version, state, actor_id, idempotency_key, expected_object_revision, created_at, updated_at, revision) VALUES (?, ?, 'local_tool_registry', ?, ?, ?, ?, 'approval_required', ?, ?, ?, ?, ?, 1)")
        .bind(&promotion_id)
        .bind(&object.id)
        .bind(&proposal.scope)
        .bind(&proposal.project_id)
        .bind(&proposal.name)
        .bind(&proposal.version)
        .bind(&actor_id)
        .bind(&idempotency_key)
        .bind(object.revision)
        .bind(timestamp)
        .bind(timestamp)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO gc_events(event_type, object_id, promotion_id, payload_json, created_at) VALUES ('promotion.requested', ?, ?, ?, ?)")
        .bind(&object.id)
        .bind(&promotion_id)
        .bind(json!({"scope": proposal.scope, "name": proposal.name, "version": proposal.version, "source": "ai_action"}).to_string())
        .bind(timestamp)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    if state.ai_auto_promote
        && action.confidence >= state.promote_confidence
        && action.risk == "low"
    {
        let tool_ref = format!("agent-gc://tools/{}/{}", proposal.name, proposal.version);
        let approver = format!("model:{}", action.model);
        let mut tx = state.db.begin().await?;
        sqlx::query("UPDATE gc_promotions SET state = 'promoted', tool_ref = ?, approved_by = ?, updated_at = ?, revision = revision + 1 WHERE id = ? AND state = 'approval_required'")
            .bind(&tool_ref)
            .bind(&approver)
            .bind(timestamp)
            .bind(&promotion_id)
            .execute(&mut *tx)
            .await?;
        let changed = sqlx::query("UPDATE gc_objects SET state = 'promoted', expires_at = NULL, revision = revision + 1 WHERE id = ? AND revision = ? AND state IN ('retained', 'eligible')")
            .bind(&object.id)
            .bind(object.revision)
            .execute(&mut *tx)
            .await?;
        if changed.rows_affected() != 1 {
            return Err(ApiError::Conflict(
                "object changed before automatic promotion".into(),
            ));
        }
        sqlx::query("INSERT INTO gc_events(event_type, object_id, promotion_id, payload_json, created_at) VALUES ('promotion.approved', ?, ?, ?, ?)")
            .bind(&object.id)
            .bind(&promotion_id)
            .bind(json!({"approved_by": approver, "tool_ref": tool_ref, "source": "ai_action"}).to_string())
            .bind(timestamp)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    let row = sqlx::query("SELECT * FROM gc_promotions WHERE id = ?")
        .bind(&promotion_id)
        .fetch_one(&state.db)
        .await?;
    Ok(json!(promotion_from_row(&row)))
}

async fn apply_ai_action_by_id(
    state: &AppState,
    id: &str,
    expected_object_revision: Option<i64>,
) -> Result<Value, ApiError> {
    let action_row = sqlx::query("SELECT * FROM gc_ai_actions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("AI action not found".into()))?;
    let action = ai_action_from_row(&action_row);
    if action.state != "proposed" {
        return Ok(json!(action));
    }
    if expected_object_revision.is_some_and(|value| value != action.expected_object_revision) {
        return Err(ApiError::Conflict(
            "AI action object revision changed".into(),
        ));
    }
    let object_row = sqlx::query("SELECT * FROM gc_objects WHERE id = ?")
        .bind(&action.object_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("action object not found".into()))?;
    let object = object_from_row(&object_row);
    if object.revision != action.expected_object_revision {
        return Err(ApiError::Conflict(
            "AI action object revision changed".into(),
        ));
    }
    let facts = action_safety_facts(state, &object).await?;
    let unsafe_reason = |reason: &'static str| async move {
        let view = finish_ai_action(state, id, "skipped", Some(reason)).await?;
        Ok::<Value, ApiError>(json!(view))
    };
    match action.action.as_str() {
        "delete" => {
            if action.confidence < state.delete_confidence {
                return unsafe_reason("delete requires the configured minimum confidence").await;
            }
            if action.risk != "low" {
                return unsafe_reason("delete requires low model risk").await;
            }
            if !facts.expired {
                return unsafe_reason("delete requires an expired object").await;
            }
            if facts.references > 0 {
                return unsafe_reason("delete blocked by active references").await;
            }
            if facts.legal_hold {
                return unsafe_reason("delete blocked by legal hold").await;
            }
            if facts.pending_promotions > 0 {
                return unsafe_reason("delete blocked by pending promotion").await;
            }
            if !matches!(object.state.as_str(), "retained" | "eligible") {
                return unsafe_reason("delete requires a retained or eligible object").await;
            }
            let mut tx = state.db.begin().await?;
            let changed = sqlx::query("UPDATE gc_objects SET state = 'purging', revision = revision + 1 WHERE id = ? AND revision = ? AND state IN ('retained', 'eligible')")
                .bind(&object.id)
                .bind(object.revision)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if changed != 1 {
                return Err(ApiError::Conflict("object changed before delete".into()));
            }
            sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.purge_started', ?, ?, ?)")
                .bind(&object.id)
                .bind(json!({"source": "ai_action", "action_id": id}).to_string())
                .bind(now())
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            let shared_count: i64 = if let Some(storage_ref) = object.storage_ref.as_deref() {
                sqlx::query("SELECT COUNT(*) AS count FROM gc_objects WHERE storage_ref = ? AND state != 'deleted'")
                    .bind(storage_ref)
                    .fetch_one(&state.db)
                    .await?
                    .get("count")
            } else {
                0
            };
            if shared_count <= 1 {
                state.blobs.remove(object.storage_ref.as_deref()).await?;
            }
            sqlx::query("UPDATE gc_objects SET state = 'deleted', revision = revision + 1 WHERE id = ? AND state = 'purging'")
                .bind(&object.id)
                .execute(&state.db)
                .await?;
            sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('object.deleted', ?, ?, ?)")
                .bind(&object.id)
                .bind(json!({"source": "ai_action", "action_id": id}).to_string())
                .bind(now())
                .execute(&state.db)
                .await?;
            Ok(json!(finish_ai_action(state, id, "applied", None).await?))
        }
        "archive" => {
            if action.confidence < AI_MUTATION_MIN_CONFIDENCE || action.risk == "high" {
                return unsafe_reason("archive requires confidence >= 0.80 and non-high risk")
                    .await;
            }
            if !matches!(object.state.as_str(), "retained" | "eligible") {
                return unsafe_reason("archive requires a retained or eligible object").await;
            }
            let retention = action.archive_retention.as_deref().unwrap_or("archived");
            if !matches!(
                retention,
                "cache" | "failed" | "completed" | "candidate" | "archived"
            ) {
                return unsafe_reason("invalid archive retention").await;
            }
            let changed = sqlx::query("UPDATE gc_objects SET state = 'archived', retention_class = ?, expires_at = NULL, revision = revision + 1 WHERE id = ? AND revision = ?")
                .bind(retention)
                .bind(&object.id)
                .bind(object.revision)
                .execute(&state.db)
                .await?
                .rows_affected();
            if changed != 1 {
                return Err(ApiError::Conflict("object changed before archive".into()));
            }
            Ok(json!(finish_ai_action(state, id, "applied", None).await?))
        }
        "organize" => {
            if action.confidence < AI_MUTATION_MIN_CONFIDENCE || action.risk == "high" {
                return unsafe_reason("organize requires confidence >= 0.80 and non-high risk")
                    .await;
            }
            if !matches!(object.state.as_str(), "retained" | "eligible" | "archived") {
                return unsafe_reason("organize requires a retained, eligible, or archived object")
                    .await;
            }
            let name = action.organization_name.as_deref().unwrap_or(&object.name);
            if !valid_name(name) {
                return unsafe_reason("organization name is not safe").await;
            }
            let retention = action
                .organization_retention
                .as_deref()
                .unwrap_or(&object.retention_class);
            if !matches!(
                retention,
                "cache" | "failed" | "completed" | "candidate" | "archived"
            ) {
                return unsafe_reason("invalid organization retention").await;
            }
            let changed = sqlx::query("UPDATE gc_objects SET name = ?, retention_class = ?, revision = revision + 1 WHERE id = ? AND revision = ?")
                .bind(name)
                .bind(retention)
                .bind(&object.id)
                .bind(object.revision)
                .execute(&state.db)
                .await?
                .rows_affected();
            if changed != 1 {
                return Err(ApiError::Conflict(
                    "object changed before organization".into(),
                ));
            }
            Ok(json!(finish_ai_action(state, id, "applied", None).await?))
        }
        "promote" => {
            if !facts.tool_kind {
                return unsafe_reason("only tool objects can be promoted").await;
            }
            if object.storage_ref.is_none() {
                return unsafe_reason("tool promotion requires stored content").await;
            }
            if action.confidence < state.promote_confidence || action.risk != "low" {
                return unsafe_reason(
                    "promotion requires low risk and the configured minimum confidence",
                )
                .await;
            }
            let Some(proposal_value) = action.promotion.as_ref() else {
                return unsafe_reason("promotion proposal is incomplete").await;
            };
            let proposal: PromotionProposal = serde_json::from_value(proposal_value.clone())
                .map_err(|_| ApiError::BadRequest("promotion proposal is invalid".into()))?;
            let promotion = create_ai_promotion(state, id, &action, &object, &proposal).await?;
            let view = finish_ai_action(state, id, "applied", None).await?;
            Ok(json!({"action": view, "promotion": promotion}))
        }
        _ => unsafe_reason("model retained or deferred this object").await,
    }
}

async fn ai_action_plan(
    State(state): State<AppState>,
    Json(request): Json<AiActionPlanRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let model = state
        .model
        .as_ref()
        .ok_or_else(|| ApiError::Unavailable("model integration is disabled".into()))?;
    let limit = request.max_objects.unwrap_or(50).clamp(1, 200);
    let policy_version = request.policy_version.unwrap_or_else(|| "gc.ai.v1".into());
    let plan_id = format!("gcaiplan_{}", Uuid::new_v4().simple());
    let rows = if let Some(object_ids) = request.object_ids.as_ref() {
        if object_ids.is_empty() || object_ids.len() > 200 {
            return Err(ApiError::BadRequest(
                "object_ids must contain between 1 and 200 ids".into(),
            ));
        }
        let placeholders = std::iter::repeat_n("?", object_ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let query = format!(
            "SELECT * FROM gc_objects WHERE id IN ({placeholders}) AND state IN ('retained', 'eligible') ORDER BY created_at ASC"
        );
        let mut query = sqlx::query(&query);
        for object_id in object_ids {
            query = query.bind(object_id);
        }
        query.fetch_all(&state.db).await?
    } else {
        sqlx::query(
            "SELECT * FROM gc_objects WHERE state IN ('retained', 'eligible') ORDER BY created_at ASC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&state.db)
        .await?
    };
    let mut actions = Vec::new();
    for row in rows {
        let object = object_from_row(&row);
        let facts = action_safety_facts(&state, &object).await?;
        let decision = model.propose_action(&object, &facts).await?;
        let action_id = format!("gcaction_{}", Uuid::new_v4().simple());
        let timestamp = now();
        let promotion_json = decision
            .promotion
            .as_ref()
            .map(|value| serde_json::to_string(value).unwrap_or_else(|_| "{}".into()));
        sqlx::query("INSERT INTO gc_ai_actions(id, object_id, model, action, confidence, risk, reason, archive_retention, organization_name, organization_retention, promotion_json, policy_version, state, expected_object_revision, idempotency_key, created_at, updated_at, revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?, ?, 1)")
            .bind(&action_id)
            .bind(&object.id)
            .bind(&model.model)
            .bind(&decision.action)
            .bind(decision.confidence)
            .bind(&decision.risk)
            .bind(&decision.reason)
            .bind(&decision.archive_retention)
            .bind(&decision.organization_name)
            .bind(&decision.organization_retention)
            .bind(promotion_json)
            .bind(&policy_version)
            .bind(object.revision)
            .bind(format!("{plan_id}:{}", object.id))
            .bind(timestamp)
            .bind(timestamp)
            .execute(&state.db)
            .await?;
        let action_row = sqlx::query("SELECT * FROM gc_ai_actions WHERE id = ?")
            .bind(&action_id)
            .fetch_one(&state.db)
            .await?;
        let view = ai_action_from_row(&action_row);
        sqlx::query("INSERT INTO gc_events(event_type, object_id, payload_json, created_at) VALUES ('ai_action.proposed', ?, ?, ?)")
            .bind(&object.id)
            .bind(json!({"action_id": action_id, "plan_id": plan_id, "action": view.action, "confidence": view.confidence}).to_string())
            .bind(timestamp)
            .execute(&state.db)
            .await?;
        if request.auto_apply.unwrap_or(false) {
            actions.push(apply_ai_action_by_id(&state, &action_id, None).await?);
        } else {
            actions.push(json!(view));
        }
    }
    let status = if request.auto_apply.unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((
        status,
        Json(
            json!({"ok": true, "data": {"plan_id": plan_id, "auto_apply": request.auto_apply.unwrap_or(false), "actions": actions}}),
        ),
    ))
}

async fn ai_action_apply(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<AiActionApplyRequest>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!({
        "ok": true,
        "data": apply_ai_action_by_id(&state, &id, request.expected_revision).await?
    })))
}

async fn get_ai_action(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let row = sqlx::query("SELECT * FROM gc_ai_actions WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("AI action not found".into()))?;
    Ok(Json(json!({"ok": true, "data": ai_action_from_row(&row)})))
}

async fn list_ai_actions(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let rows = if let Some(state_filter) = query.state {
        sqlx::query("SELECT * FROM gc_ai_actions WHERE state = ? ORDER BY created_at DESC LIMIT ?")
            .bind(state_filter)
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT * FROM gc_ai_actions ORDER BY created_at DESC LIMIT ?")
            .bind(limit)
            .fetch_all(&state.db)
            .await?
    };
    Ok(Json(json!({
        "ok": true,
        "data": {"actions": rows.iter().map(ai_action_from_row).collect::<Vec<_>>()}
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
        model_gate: row.get::<i64, _>("model_gate") != 0,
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
    if managed(state, &root)
        || state
            .managed_paths
            .iter()
            .any(|path| path.starts_with(&root))
        || !path_allowed(&root, &state.allowed_roots)
    {
        return Err(ApiError::BadRequest(
            "cleanup root is outside allowed roots or overlaps managed storage".into(),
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
                        model_action: None,
                        model_confidence: None,
                        model_risk: None,
                        model_reason: None,
                    });
                    if candidates.len() >= max_entries {
                        break;
                    }
                }
            }
            candidates.sort_by(|left, right| left.path.cmp(&right.path));
            let model_gate = request.model_gate.unwrap_or(state.model.is_some());
            if model_gate && candidates.len() > 200 {
                return Err(ApiError::BadRequest(
                    "model-gated path sweeps are limited to 200 candidates".into(),
                ));
            }
            if model_gate {
                let model = state
                    .model
                    .as_ref()
                    .ok_or_else(|| ApiError::Unavailable("model integration is disabled".into()))?;
                for candidate in &mut candidates {
                    let decision = model.propose_path_action(candidate).await?;
                    candidate.model_action = Some(decision.action);
                    candidate.model_confidence = Some(decision.confidence);
                    candidate.model_risk = Some(decision.risk);
                    candidate.model_reason = Some(decision.reason);
                }
            }
            let candidate_json = serde_json::to_string(&candidates)
                .map_err(|err| ApiError::Internal(err.to_string()))?;
            let digest = hex::encode(Sha256::digest(candidate_json.as_bytes()));
            let id = format!("gcpath_{}", Uuid::new_v4().simple());
            let created_at = now();
            let candidate_bytes: u64 = candidates.iter().map(|candidate| candidate.size).sum();
            sqlx::query("INSERT INTO gc_path_sweeps(id, root_path, mode, state, policy_version, cutoff_at, entry_type, depth, empty_only, model_gate, plan_digest, candidate_paths_json, candidate_count, candidate_bytes, created_at) VALUES (?, ?, 'plan', 'planned', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                .bind(&id)
                .bind(root.to_string_lossy().to_string())
                .bind(request.policy_version.as_deref().unwrap_or("gc.path.v1"))
                .bind(cutoff_at)
                .bind(entry_type)
                .bind(i64::try_from(depth).map_err(|_| ApiError::BadRequest("depth is too large".into()))?)
                .bind(if empty_only { 1_i64 } else { 0_i64 })
                .bind(if model_gate { 1_i64 } else { 0_i64 })
                .bind(&digest)
                .bind(candidate_json)
                .bind(i64::try_from(candidates.len()).map_err(|_| ApiError::Internal("candidate count overflow".into()))?)
                .bind(i64::try_from(candidate_bytes).map_err(|_| ApiError::Internal("candidate bytes overflow".into()))?)
                .bind(created_at)
                .execute(&state.db)
                .await?;
            sqlx::query("INSERT INTO gc_events(event_type, payload_json, created_at) VALUES ('path.sweep_planned', ?, ?)")
                .bind(json!({"sweep_id": id, "root_path": root, "candidate_count": candidates.len(), "model_gate": model_gate}).to_string())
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
            let model_gate: bool = row.get::<i64, _>("model_gate") != 0;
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
                if canonical != path
                    || canonical == root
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
                if model_gate
                    && (candidate.model_action.as_deref() != Some("delete")
                        || candidate.model_confidence.unwrap_or(0.0) < state.delete_confidence
                        || candidate.model_risk.as_deref() != Some("low"))
                {
                    skipped += 1;
                    continue;
                }
                let Ok((modified_at, size)) = path_stats(&canonical) else {
                    skipped += 1;
                    continue;
                };
                if modified_at > cutoff_at
                    || modified_at != candidate.modified_at
                    || size != candidate.size
                {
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
        .route("/lineage/events", post(lineage_event).get(lineage_events))
        .route("/lineage/scan", post(lineage_scan))
        .route("/lineage/graph", get(lineage_graph))
        .route("/ai-actions", get(list_ai_actions))
        .route("/ai-actions/plan", post(ai_action_plan))
        .route("/ai-actions/run", post(ai_action_plan))
        .route("/ai-actions/{id}", get(get_ai_action))
        .route("/ai-actions/{id}/apply", post(ai_action_apply))
        .route("/sweeps", post(sweep))
        .route("/sweeps/{id}", get(get_sweep))
        .route("/path-sweeps", post(path_sweep))
        .route("/path-sweeps/{id}", get(get_path_sweep))
        .route("/events", get(events))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn init_state_with_config(config: &cli::RuntimeConfig) -> Result<AppState, ApiError> {
    fs::create_dir_all(&config.data_dir)
        .await
        .map_err(ApiError::io)?;
    let database_url = config.database_url.clone();
    let options = SqliteConnectOptions::from_str(&database_url)
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .create_if_missing(true);
    let db = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    sqlx::migrate!("./migrations").run(&db).await?;
    let blobs = BlobStore::new(config.blob_store.clone(), config.max_object_bytes).await?;
    let model = match (config.model_base_url.clone(), config.model_api_key.clone()) {
        (Some(base_url), Some(api_key))
            if !base_url.trim().is_empty() && !api_key.trim().is_empty() =>
        {
            Some(ModelClient {
                http: HttpClient::builder()
                    .timeout(Duration::from_millis(config.model_timeout_ms))
                    .build()
                    .map_err(|err| {
                        ApiError::Internal(format!("model client setup failed: {err}"))
                    })?,
                base_url: base_url
                    .trim_end_matches('/')
                    .trim_end_matches("/v1")
                    .to_string(),
                api_key,
                model: config.model_name.clone(),
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            warn!("only one model setting is present, model review is disabled");
            None
        }
        _ => None,
    };
    let mut managed_paths = vec![blobs.root.clone()];
    for path in [&config.data_dir, &config.tool_center_root] {
        managed_paths.push(match fs::canonicalize(path).await {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::path::absolute(path).map_err(ApiError::io)?
            }
            Err(err) => return Err(ApiError::io(err)),
        });
    }
    Ok(AppState {
        managed_paths,
        delete_confidence: config.delete_confidence,
        promote_confidence: config.promote_confidence,
        db,
        blobs,
        max_object_bytes: config.max_object_bytes,
        model,
        allowed_roots: config.allowed_roots.clone(),
        workspace_excludes: config.workspace_excludes.clone(),
        watch_interval_ms: config.watch_interval_ms,
        ai_auto_promote: config.ai_auto_promote,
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

async fn serve_http(state: AppState, bind: String) -> Result<(), String> {
    spawn_workspace_watcher(state.clone());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|err| format!("agent-gc bind failed on {bind}: {err}"))?;
    info!(%bind, version = VERSION, "agent-gc listening");
    axum::serve(listener, build_router(state))
        .await
        .map_err(|err| format!("agent-gc stopped: {err}"))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            env::var("RUST_LOG").unwrap_or_else(|_| "agent_gc=info,tower_http=info".into()),
        )
        .init();
    if let Err(err) = cli::run(cli::Cli::parse()).await {
        eprintln!("agent-gc: {err}");
        std::process::exit(1);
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
                managed_paths: vec![blobs.root.clone()],
                delete_confidence: AI_DELETE_MIN_CONFIDENCE,
                promote_confidence: AI_PROMOTE_MIN_CONFIDENCE,
                db,
                blobs,
                max_object_bytes: DEFAULT_MAX_BYTES,
                model: None,
                allowed_roots: vec![],
                workspace_excludes: vec![],
                watch_interval_ms: 0,
                ai_auto_promote: false,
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
            .clone()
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

    #[test]
    fn parses_strict_model_action_and_defaults_unknown_risk_to_high() {
        let action = parse_model_action(
            "```json\n{\"action\":\"archive\",\"confidence\":1.4,\"reason\":\"keep a recoverable copy\",\"risk\":\"unknown\",\"archive_retention\":\"archived\"}\n```",
        )
        .expect("action");
        assert_eq!(action.action, "archive");
        assert_eq!(action.confidence, 1.0);
        assert_eq!(action.risk, "high");
        assert_eq!(action.archive_retention.as_deref(), Some("archived"));
    }

    #[tokio::test]
    async fn ai_delete_requires_expiry_and_applies_only_after_recheck() {
        let (state, _dir) = test_state().await;
        let app = build_router(state.clone());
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
                            "name": "model-delete",
                            "content_base64": base64::engine::general_purpose::STANDARD.encode("delete-me"),
                            "expires_at": now() + 3600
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
                    .expect("seal"),
            )
            .await
            .expect("seal");
        let object = sqlx::query("SELECT revision FROM gc_objects WHERE id = ?")
            .bind(&object_id)
            .fetch_one(&state.db)
            .await
            .expect("object")
            .get::<i64, _>("revision");
        sqlx::query("INSERT INTO gc_ai_actions(id, object_id, model, action, confidence, risk, reason, policy_version, state, expected_object_revision, idempotency_key, created_at, updated_at, revision) VALUES ('gcaction_test_delete', ?, 'test-model', 'delete', 0.99, 'low', 'model test', 'gc.ai.test', 'proposed', ?, 'test-delete', ?, ?, 1)")
            .bind(&object_id)
            .bind(object)
            .bind(now())
            .bind(now())
            .execute(&state.db)
            .await
            .expect("action");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ai-actions/gcaction_test_delete/apply")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("apply"),
            )
            .await
            .expect("apply");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["data"]["state"], "skipped");

        sqlx::query("UPDATE gc_objects SET expires_at = 0, revision = revision + 1 WHERE id = ?")
            .bind(&object_id)
            .execute(&state.db)
            .await
            .expect("expire");
        let object = sqlx::query("SELECT revision FROM gc_objects WHERE id = ?")
            .bind(&object_id)
            .fetch_one(&state.db)
            .await
            .expect("object")
            .get::<i64, _>("revision");
        sqlx::query("INSERT INTO gc_ai_actions(id, object_id, model, action, confidence, risk, reason, policy_version, state, expected_object_revision, idempotency_key, created_at, updated_at, revision) VALUES ('gcaction_test_delete2', ?, 'test-model', 'delete', 0.99, 'low', 'model test', 'gc.ai.test', 'proposed', ?, 'test-delete-2', ?, ?, 1)")
            .bind(&object_id)
            .bind(object)
            .bind(now())
            .bind(now())
            .execute(&state.db)
            .await
            .expect("action");
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ai-actions/gcaction_test_delete2/apply")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("apply"),
            )
            .await
            .expect("apply");
        assert_eq!(body_json(response).await["data"]["state"], "applied");
        let state_value = sqlx::query("SELECT state FROM gc_objects WHERE id = ?")
            .bind(&object_id)
            .fetch_one(&state.db)
            .await
            .expect("object")
            .get::<String, _>("state");
        assert_eq!(state_value, "deleted");
    }

    #[tokio::test]
    async fn ai_archive_and_organize_preserve_object_content() {
        let (state, _dir) = test_state().await;
        let response = register_test_object(&state, "archive-me", now() + 3600).await;
        let object_id = response["data"]["id"].as_str().unwrap().to_string();
        let object = sqlx::query("SELECT revision FROM gc_objects WHERE id = ?")
            .bind(&object_id)
            .fetch_one(&state.db)
            .await
            .unwrap()
            .get::<i64, _>("revision");
        sqlx::query("INSERT INTO gc_ai_actions(id, object_id, model, action, confidence, risk, reason, archive_retention, policy_version, state, expected_object_revision, idempotency_key, created_at, updated_at, revision) VALUES ('gcaction_test_archive', ?, 'test-model', 'archive', 0.8, 'medium', 'preserve', 'archived', 'gc.ai.test', 'proposed', ?, 'test-archive', ?, ?, 1)")
            .bind(&object_id)
            .bind(object)
            .bind(now())
            .bind(now())
            .execute(&state.db)
            .await
            .unwrap();
        let app = build_router(state.clone());
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ai-actions/gcaction_test_archive/apply")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(body_json(response).await["data"]["state"], "applied");
        let object =
            sqlx::query("SELECT state, retention_class, storage_ref FROM gc_objects WHERE id = ?")
                .bind(&object_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(object.get::<String, _>("state"), "archived");
        assert_eq!(object.get::<String, _>("retention_class"), "archived");
        assert!(object.get::<Option<String>, _>("storage_ref").is_some());
    }

    #[tokio::test]
    async fn ai_action_plan_uses_openai_compatible_model_and_persists_proposal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock listener");
        let address = listener.local_addr().expect("mock address");
        let model_content = json!({
            "action": "archive",
            "confidence": 0.91,
            "risk": "low",
            "reason": "keep a recoverable copy",
            "archive_retention": "archived"
        })
        .to_string();
        let mock = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let model_content = model_content.clone();
                async move {
                    Json(json!({
                        "choices": [{"message": {"content": model_content}}]
                    }))
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, mock).await.expect("mock server");
        });
        let (mut state, _dir) = test_state().await;
        state.model = Some(ModelClient {
            http: HttpClient::new(),
            base_url: format!("http://{}", address),
            api_key: "test-key".into(),
            model: "test-model".into(),
        });
        let object = register_test_object(&state, "model-plan", now() + 3600).await;
        let app = build_router(state.clone());
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/ai-actions/plan")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "object_ids": [object["data"]["id"]],
                            "max_objects": 1
                        }))
                        .expect("plan body"),
                    ))
                    .expect("plan"),
            )
            .await
            .expect("plan");
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = body_json(response).await;
        assert_eq!(body["data"]["actions"][0]["action"], "archive");
        assert_eq!(body["data"]["actions"][0]["state"], "proposed");
        let action_id = body["data"]["actions"][0]["id"]
            .as_str()
            .expect("action id");
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/ai-actions/{action_id}/apply"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .expect("apply"),
            )
            .await
            .expect("apply");
        assert_eq!(body_json(response).await["data"]["state"], "applied");
        let state_value = sqlx::query("SELECT state FROM gc_objects WHERE id = ?")
            .bind(object["data"]["id"].as_str().unwrap())
            .fetch_one(&state.db)
            .await
            .expect("object")
            .get::<String, _>("state");
        assert_eq!(state_value, "archived");
    }

    async fn register_test_object(state: &AppState, name: &str, expires_at: i64) -> Value {
        let app = build_router(state.clone());
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/objects")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "kind": "file",
                            "name": name,
                            "content_base64": base64::engine::general_purpose::STANDARD.encode("preserve"),
                            "expires_at": expires_at
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = body_json(response).await;
        let id = body["data"]["id"].as_str().unwrap();
        build_router(state.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/objects/{id}/seal"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        body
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
    async fn model_gated_path_sweep_does_not_fallback_without_model() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("model-gated-paths");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::write(root.join("old.log"), "keep unless reviewed").expect("file");
        let app = build_router(state);
        let response = app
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
                            "older_than_seconds": 0,
                            "model_gate": true
                        }))
                        .expect("plan"),
                    ))
                    .expect("plan"),
            )
            .await
            .expect("plan");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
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

    #[tokio::test]
    async fn lineage_records_file_content_process_and_parent_edges() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("lineage");
        std::fs::create_dir_all(&root).expect("lineage root");
        let input = root.join("input.txt");
        let output = root.join("output.txt");
        std::fs::write(&input, "same content").expect("input");
        std::fs::write(&output, "same content").expect("output");
        let app = build_router(state);
        let event = |operation: &str,
                     path: &std::path::Path,
                     related_path: Option<&std::path::Path>,
                     pid: i64,
                     parent_pid: Option<i64>| {
            let process = json!({
                "pid": pid,
                "parent_pid": parent_pid,
                "started_at": 1,
                "executable": "python",
                "command_line": "python build.py",
                "cwd": root
            });
            let body = json!({
                "operation": operation,
                "path": path,
                "related_path": related_path,
                "sha256": hex::encode(Sha256::digest(b"same content")),
                "size": 12,
                "task_id": "task-lineage",
                "source": "runner",
                "process": process
            });
            axum::http::Request::builder()
                .method("POST")
                .uri("/lineage/events")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).expect("event json")))
                .expect("event request")
        };
        let response = app
            .clone()
            .oneshot(event("read", &input, None, 100, None))
            .await
            .expect("parent event");
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(event("copy", &output, Some(&input), 101, Some(100)))
            .await
            .expect("child event");
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/lineage/graph?task_id=task-lineage")
                    .body(Body::empty())
                    .expect("graph request"),
            )
            .await
            .expect("graph");
        let body = body_json(response).await;
        assert_eq!(body["data"]["files"].as_array().expect("files").len(), 2);
        let edges = body["data"]["edges"].as_array().expect("edges");
        assert!(edges.iter().any(|edge| edge["relation"] == "read"));
        assert!(edges.iter().any(|edge| edge["relation"] == "copied_to"));
        assert!(edges.iter().any(|edge| edge["relation"] == "same_content"));
        assert!(edges.iter().any(|edge| edge["relation"] == "spawned"));
        let response = app
            .clone()
            .oneshot(event("read", &input, None, 100, None))
            .await
            .expect("repeated event");
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/lineage/graph?task_id=task-lineage")
                    .body(Body::empty())
                    .expect("repeat graph request"),
            )
            .await
            .expect("repeat graph");
        let repeated_edges = body_json(response).await["data"]["edges"]
            .as_array()
            .expect("repeated edges")
            .len();
        let response = app
            .clone()
            .oneshot(event("read", &input, None, 100, None))
            .await
            .expect("second repeated event");
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/lineage/graph?task_id=task-lineage")
                    .body(Body::empty())
                    .expect("second repeat graph request"),
            )
            .await
            .expect("second repeat graph");
        let second_repeated_edges = body_json(response).await["data"]["edges"]
            .as_array()
            .expect("second repeated edges")
            .len();
        assert_eq!(second_repeated_edges, repeated_edges);
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/lineage/graph?process_id=gcproc_101_1")
                    .body(Body::empty())
                    .expect("process graph request"),
            )
            .await
            .expect("process graph");
        let process_body = body_json(response).await;
        let process_edges = process_body["data"]["edges"]
            .as_array()
            .expect("process edges");
        assert!(
            process_edges
                .iter()
                .any(|edge| edge["relation"] == "spawned")
        );
    }

    #[tokio::test]
    async fn lineage_scan_is_bounded_and_skips_sensitive_files() {
        let (state, dir) = test_state().await;
        let root = dir.path().join("scan-root");
        std::fs::create_dir_all(&root).expect("scan root");
        std::fs::write(root.join("visible.txt"), "visible").expect("visible");
        std::fs::write(root.join(".env"), "SECRET=do-not-read").expect("secret");
        std::fs::write(
            dir.path().join("blob-store").join("managed.txt"),
            "internal",
        )
        .expect("managed file");
        let response = lineage_scan(
            State(state),
            Json(LineageScanRequest {
                root_path: dir.path().to_string_lossy().to_string(),
                workspace_id: None,
                task_id: Some("task-scan".into()),
                max_files: Some(10),
                max_bytes: Some(1024),
            }),
        )
        .await
        .expect("lineage scan");
        assert_eq!(response.0["data"]["observed_files"], 1);
        assert_eq!(response.0["data"]["scanned_files"], 1);
    }

    #[tokio::test]
    async fn lineage_rejects_unknown_operations_and_invalid_process_ids() {
        let (state, dir) = test_state().await;
        let path = dir.path().join("event.txt");
        std::fs::write(&path, "event").expect("event file");
        let error = lineage_record_event(
            &state,
            LineageEventRequest {
                operation: "destroy_everything".into(),
                path: Some(path.to_string_lossy().to_string()),
                related_path: None,
                file_id: None,
                sha256: None,
                size: None,
                workspace_id: None,
                task_id: None,
                source: None,
                evidence: None,
                process: None,
            },
        )
        .await
        .expect_err("unknown operation must fail");
        assert!(matches!(error, ApiError::BadRequest(_)));
        let error = lineage_record_event(
            &state,
            LineageEventRequest {
                operation: "read".into(),
                path: Some(path.to_string_lossy().to_string()),
                related_path: None,
                file_id: None,
                sha256: None,
                size: None,
                workspace_id: None,
                task_id: None,
                source: None,
                evidence: None,
                process: Some(LineageProcessInput {
                    pid: 0,
                    ..Default::default()
                }),
            },
        )
        .await
        .expect_err("zero pid must fail");
        assert!(matches!(error, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn lineage_process_spawn_can_be_recorded_without_a_file_path() {
        let (state, _dir) = test_state().await;
        let result = lineage_record_event(
            &state,
            LineageEventRequest {
                operation: "process_spawn".into(),
                path: None,
                related_path: None,
                file_id: None,
                sha256: None,
                size: None,
                workspace_id: None,
                task_id: Some("task-process".into()),
                source: Some("runner".into()),
                evidence: Some(json!({"argv": ["python", "build.py"]})),
                process: Some(LineageProcessInput {
                    pid: 202,
                    parent_pid: Some(101),
                    started_at: Some(2),
                    executable: Some("python".into()),
                    command_line: Some("python build.py".into()),
                    cwd: None,
                }),
            },
        )
        .await
        .expect("fileless process event");
        assert!(result["file_id"].is_null());
        let event_path: Option<String> =
            sqlx::query_scalar("SELECT canonical_path FROM gc_lineage_events WHERE id = ?")
                .bind(result["event_id"].as_str().expect("event id"))
                .fetch_one(&state.db)
                .await
                .expect("event row");
        assert!(event_path.is_none());
    }
}
