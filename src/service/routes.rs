use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use pgp::types::KeyDetails;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::error::ApiError;
use super::jobs::{Action, Report};
use super::opening::{
    CopyWork, Keyring, Lock, OpenWork, Opening, SealWork, DEFAULT_KEY, RECOVERY_KEY, RULE_PREFIX,
};
use super::paths::{self, resolve};
use super::secrets::Secret;
use super::ServiceState;
use crate::keys::{self, UnlockedKey};
use crate::open::open_to_memory;
use crate::phrase::RecoveryPhrase;
use crate::seal::EXTENSION;
use crate::{inspect, CipherError};

/// Largest file shown without writing it in clear on the disk.
pub const PREVIEW_LIMIT: u64 = 100 * 1024 * 1024;

/// Most paths classified in one request.
pub const MAX_INSPECTED: usize = 1000;

const DEFAULT_UID: &str = "NAS default key";
pub const KEY_FILE_TYPE: &str = "application/pgp-keys";

type Shared = State<Arc<ServiceState>>;

pub fn router(state: Arc<ServiceState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/activate", post(activate))
        .route("/recovery/check", post(check_recovery))
        .route("/recovery/key-file", post(recovery_key_file))
        .route("/keys/{name}/key-file", get(key_file))
        .route("/keys/{name}/password", post(change_password))
        .route("/rules/{id}", put(create_rule).delete(remove_rule))
        .route("/inspect", post(inspect_paths))
        .route("/jobs", get(list_jobs).post(start_job))
        .route("/jobs/{id}", get(job).delete(cancel_job))
        .route("/preview", post(preview))
        .route("/remembered", delete(forget))
        .with_state(state)
}

/// Runs filesystem and key work away from the threads that serve requests.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| ApiError::from(CipherError::from(io::Error::other(error))))?
}

/// Waits as long as the wrong passwords sent before require.
async fn throttle(state: &ServiceState) {
    let delay = state.throttle.delay();
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

fn strong(secret: &Secret) -> Result<(), ApiError> {
    if secret.is_strong() {
        Ok(())
    } else {
        Err(ApiError::WeakPassword)
    }
}

/// Accepts the names of the keys that unlock files, never the recovery key.
fn file_key(name: &str) -> Result<&str, ApiError> {
    if name == DEFAULT_KEY || name.starts_with(RULE_PREFIX) {
        Ok(name)
    } else {
        Err(ApiError::KeyNotFound)
    }
}

fn recovery_key(words: &Secret, keyring: &Keyring) -> Result<UnlockedKey, ApiError> {
    let phrase = RecoveryPhrase::parse(words.as_str())?;
    Ok(UnlockedKey::recovery(&phrase, &keyring.recovery)?)
}

fn key_file_response(text: String) -> Response {
    ([(header::CONTENT_TYPE, KEY_FILE_TYPE)], text).into_response()
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn status(State(state): Shared) -> Result<Json<Value>, ApiError> {
    blocking(move || {
        let names = state.store.names()?;
        let recovery = state
            .store
            .public(RECOVERY_KEY)?
            .map(|key| key.fingerprint().to_string());
        let active = recovery.is_some() && names.iter().any(|name| name == DEFAULT_KEY);
        let rules: Vec<&str> = names
            .iter()
            .filter_map(|name| name.strip_prefix(RULE_PREFIX))
            .collect();
        Ok(Json(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "active": active,
            "recovery": recovery,
            "rules": rules,
        })))
    })
    .await
}

#[derive(Deserialize)]
struct PasswordBody {
    password: Secret,
}

/// Creates the default key and the recovery key. The words are returned this once only.
async fn activate(
    State(state): Shared,
    Json(body): Json<PasswordBody>,
) -> Result<impl IntoResponse, ApiError> {
    strong(&body.password)?;
    let _changes = state.changes.lock().await;
    let state = state.clone();
    blocking(move || {
        if state.store.public(DEFAULT_KEY)?.is_some() {
            return Err(ApiError::AlreadyActive);
        }
        let mut rng = rand::rng();
        let phrase = RecoveryPhrase::generate(&mut rng);
        let recovery = keys::public(&keys::recovery(&phrase)?);
        state.store.save_public(RECOVERY_KEY, &recovery)?;
        let key = keys::create(&mut rng, DEFAULT_UID, &body.password.password())?;
        state.store.save_secret(DEFAULT_KEY, &key)?;
        let created = json!({
            "words": phrase.words(),
            "recovery": recovery.fingerprint().to_string(),
        });
        Ok((StatusCode::CREATED, Json(created)))
    })
    .await
}

#[derive(Deserialize)]
struct WordsBody {
    words: Secret,
}

async fn check_recovery(
    State(state): Shared,
    Json(body): Json<WordsBody>,
) -> Result<StatusCode, ApiError> {
    blocking(move || {
        recovery_key(&body.words, &state.keyring()?)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// The recovery key for GnuPG, derived again from the words. It is not stored on the NAS.
async fn recovery_key_file(
    State(state): Shared,
    Json(body): Json<WordsBody>,
) -> Result<Response, ApiError> {
    blocking(move || {
        let key = recovery_key(&body.words, &state.keyring()?)?;
        Ok(key_file_response(keys::armored(key.secret())?))
    })
    .await
}

/// A key of the NAS for GnuPG, still locked by its password.
async fn key_file(State(state): Shared, Path(name): Path<String>) -> Result<Response, ApiError> {
    blocking(move || {
        let key = state
            .store
            .secret(file_key(&name)?)?
            .ok_or(ApiError::KeyNotFound)?;
        Ok(key_file_response(keys::armored(&key)?))
    })
    .await
}

#[derive(Deserialize)]
struct PasswordChange {
    current: Secret,
    new: Secret,
}

async fn change_password(
    State(state): Shared,
    Path(name): Path<String>,
    Json(body): Json<PasswordChange>,
) -> Result<StatusCode, ApiError> {
    strong(&body.new)?;
    throttle(&state).await;
    let _changes = state.changes.lock().await;
    let state = state.clone();
    blocking(move || {
        let name = file_key(&name)?;
        let key = state.store.secret(name)?.ok_or(ApiError::KeyNotFound)?;
        let changed = keys::change_password(
            &mut rand::rng(),
            &key,
            &body.current.password(),
            &body.new.password(),
        );
        let changed = settle(&state, changed)?;
        state.store.save_secret(name, &changed)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// Counts a wrong password against the next attempts, and a right one clears them.
fn settle<T>(state: &ServiceState, result: crate::Result<T>) -> crate::Result<T> {
    match &result {
        Ok(_) => state.throttle.succeeded(),
        Err(CipherError::WrongPassword) => state.throttle.failed(),
        Err(_) => {}
    }
    result
}

fn rule_key(id: &str) -> String {
    format!("{RULE_PREFIX}{id}")
}

async fn create_rule(
    State(state): Shared,
    Path(id): Path<String>,
    Json(body): Json<PasswordBody>,
) -> Result<StatusCode, ApiError> {
    strong(&body.password)?;
    let _changes = state.changes.lock().await;
    let state = state.clone();
    blocking(move || {
        state.keyring()?;
        let name = rule_key(&id);
        if state.store.public(&name)?.is_some() {
            return Err(ApiError::KeyExists);
        }
        let uid = format!("NAS rule {id}");
        let key = keys::create(&mut rand::rng(), &uid, &body.password.password())?;
        state.store.save_secret(&name, &key)?;
        Ok(StatusCode::CREATED)
    })
    .await
}

/// Removes the key of a rule once its password is confirmed. Its files stay readable with the
/// recovery key.
async fn remove_rule(
    State(state): Shared,
    Path(id): Path<String>,
    Json(body): Json<PasswordBody>,
) -> Result<StatusCode, ApiError> {
    throttle(&state).await;
    let _changes = state.changes.lock().await;
    let state = state.clone();
    blocking(move || {
        let name = rule_key(&id);
        let key = state.store.secret(&name)?.ok_or(ApiError::KeyNotFound)?;
        settle(&state, UnlockedKey::unlock(&key, &body.password.password()))?;
        state.store.remove(&name)?;
        state.remembered.forget();
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[derive(Deserialize)]
struct PathsBody {
    paths: Vec<String>,
}

#[derive(Serialize)]
struct Inspected {
    path: String,
    #[serde(flatten)]
    state: FileState,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum FileState {
    Plain,
    Encrypted { lock: Lock },
    Damaged,
    Unreadable { error: &'static str },
}

/// Tells for each path whether it is encrypted, and who can open it.
async fn inspect_paths(
    State(state): Shared,
    Json(body): Json<PathsBody>,
) -> Result<Json<Vec<Inspected>>, ApiError> {
    if body.paths.len() > MAX_INSPECTED {
        return Err(ApiError::InvalidRequest("too_many_paths"));
    }
    blocking(move || {
        let keyring = state.keyring()?;
        let inspected = body
            .paths
            .into_iter()
            .map(|raw| {
                let state = match resolve(&state.root, &raw) {
                    Err(error) => FileState::Unreadable {
                        error: error.code(),
                    },
                    Ok(path) => match inspect::inspect(&path) {
                        Ok(None) => FileState::Plain,
                        Ok(Some(envelope)) => FileState::Encrypted {
                            lock: keyring.lock(&envelope),
                        },
                        Err(CipherError::Damaged) => FileState::Damaged,
                        Err(error) => FileState::Unreadable {
                            error: error.code(),
                        },
                    },
                };
                Inspected { path: raw, state }
            })
            .collect();
        Ok(Json(inspected))
    })
    .await
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LockRequest {
    Default,
    Rule { id: String },
    Password { password: Secret },
}

#[derive(Deserialize)]
struct CopyRequest {
    from: String,
    to: String,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum JobRequest {
    Seal {
        paths: Vec<String>,
        lock: LockRequest,
    },
    Copy {
        copies: Vec<CopyRequest>,
        lock: LockRequest,
    },
    Open {
        paths: Vec<String>,
        password: Option<Secret>,
        words: Option<Secret>,
        #[serde(default)]
        remember: bool,
    },
}

/// The regular files under the selected paths, with their total size.
fn selected_files(state: &ServiceState, raw: &[String]) -> Result<(Vec<PathBuf>, u64), ApiError> {
    let selected = raw
        .iter()
        .map(|raw| resolve(&state.root, raw))
        .collect::<Result<Vec<_>, _>>()?;
    let files = paths::files(&selected)?;
    let bytes = files
        .iter()
        .filter_map(|file| file.symlink_metadata().ok())
        .map(|metadata| metadata.len())
        .sum();
    Ok((files, bytes))
}

/// The keys and the password a seal is meant for, always with the recovery key.
fn seal_work(keyring: Keyring, lock: LockRequest) -> Result<SealWork, ApiError> {
    let (mut keys, password) = match lock {
        LockRequest::Default => (vec![key_of(&keyring, DEFAULT_KEY)?], None),
        LockRequest::Rule { id } => (vec![key_of(&keyring, &rule_key(&id))?], None),
        LockRequest::Password { password } => {
            strong(&password)?;
            (Vec::new(), Some(password))
        }
    };
    keys.push(keyring.recovery);
    Ok(SealWork { keys, password })
}

/// The originals of a copy operation, in order, with their targets and their total size.
struct Copies {
    files: Vec<PathBuf>,
    targets: HashMap<PathBuf, PathBuf>,
    bytes: u64,
}

/// Resolves a copy operation. An original is a regular file sent once, a target an encrypted name
/// in a folder that exists.
fn copy_targets(state: &ServiceState, copies: &[CopyRequest]) -> Result<Copies, ApiError> {
    if copies.is_empty() || copies.len() > paths::MAX_FILES {
        return Err(ApiError::InvalidRequest("too_many_files"));
    }
    let mut files = Vec::with_capacity(copies.len());
    let mut targets = HashMap::with_capacity(copies.len());
    let mut bytes = 0u64;
    for copy in copies {
        let from = resolve(&state.root, &copy.from)?;
        let to = resolve(&state.root, &copy.to)?;
        let sealed = to
            .extension()
            .is_some_and(|extension| extension == EXTENSION);
        if !sealed || to == from {
            return Err(ApiError::InvalidPath);
        }
        let metadata = from.symlink_metadata().map_err(|_| ApiError::InvalidPath)?;
        if !metadata.is_file() {
            return Err(CipherError::NotAFile(from).into());
        }
        if targets.insert(from.clone(), to).is_some() {
            return Err(ApiError::InvalidRequest("duplicate_path"));
        }
        bytes = bytes.saturating_add(metadata.len());
        files.push(from);
    }
    Ok(Copies {
        files,
        targets,
        bytes,
    })
}

/// Starts sealing or opening the selected files, or sealing copies of them elsewhere. The
/// operation goes on after the answer.
async fn start_job(
    State(state): Shared,
    Json(request): Json<JobRequest>,
) -> Result<(StatusCode, Json<Report>), ApiError> {
    if let JobRequest::Open {
        password: Some(_), ..
    } = &request
    {
        throttle(&state).await;
    }
    let shared = state.clone();
    let report = blocking(move || match request {
        JobRequest::Seal { paths, lock } => {
            let work = seal_work(state.keyring()?, lock)?;
            let (files, bytes) = selected_files(&state, &paths)?;
            Ok(state
                .jobs
                .start(Action::Seal, files, bytes.saturating_mul(2), work)
                .report())
        }
        JobRequest::Copy { copies, lock } => {
            let seal = seal_work(state.keyring()?, lock)?;
            let copies = copy_targets(&state, &copies)?;
            let work = CopyWork {
                seal,
                targets: copies.targets,
            };
            Ok(state
                .jobs
                .start(
                    Action::Seal,
                    copies.files,
                    copies.bytes.saturating_mul(2),
                    work,
                )
                .report())
        }
        JobRequest::Open {
            paths,
            password,
            words,
            remember,
        } => {
            let keyring = state.keyring()?;
            let recovery = words
                .map(|words| recovery_key(&words, &keyring))
                .transpose()?;
            let (files, bytes) = selected_files(&state, &paths)?;
            let opening = Opening::new(shared, keyring, password, recovery, remember);
            Ok(state
                .jobs
                .start(Action::Open, files, bytes, OpenWork(opening))
                .report())
        }
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(report)))
}

fn key_of(keyring: &Keyring, name: &str) -> Result<crate::SignedPublicKey, ApiError> {
    keyring
        .keys
        .iter()
        .find(|(stored, _)| stored == name)
        .map(|(_, key)| key.clone())
        .ok_or(ApiError::KeyNotFound)
}

async fn list_jobs(State(state): Shared) -> Json<Vec<Report>> {
    Json(state.jobs.reports())
}

async fn job(State(state): Shared, Path(id): Path<u64>) -> Result<Json<Report>, ApiError> {
    state
        .jobs
        .get(id)
        .map(|job| Json(job.report()))
        .ok_or(ApiError::JobNotFound)
}

async fn cancel_job(State(state): Shared, Path(id): Path<u64>) -> Result<StatusCode, ApiError> {
    let job = state.jobs.get(id).ok_or(ApiError::JobNotFound)?;
    job.cancel();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PreviewRequest {
    path: String,
    password: Option<Secret>,
    words: Option<Secret>,
    #[serde(default)]
    remember: bool,
}

/// The content of an encrypted file, decrypted in memory only.
async fn preview(
    State(state): Shared,
    Json(request): Json<PreviewRequest>,
) -> Result<Response, ApiError> {
    if request.password.is_some() {
        throttle(&state).await;
    }
    let shared = state.clone();
    blocking(move || {
        let path = resolve(&state.root, &request.path)?;
        let keyring = state.keyring()?;
        let recovery = request
            .words
            .map(|words| recovery_key(&words, &keyring))
            .transpose()?;
        let opening = Opening::new(
            shared,
            keyring,
            request.password,
            recovery,
            request.remember,
        );
        let content =
            opening.with_opener(&path, |opener| open_to_memory(&path, opener, PREVIEW_LIMIT));
        opening.settle_password();
        let content = content?;
        Ok((
            [(header::CONTENT_TYPE, "application/octet-stream")],
            content,
        )
            .into_response())
    })
    .await
}

/// Forgets every remembered password and unlocked key, as at the end of a session.
async fn forget(State(state): Shared) -> StatusCode {
    state.remembered.forget();
    StatusCode::NO_CONTENT
}
