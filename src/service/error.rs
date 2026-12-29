use std::io;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use crate::CipherError;

#[derive(Debug)]
pub enum ApiError {
    Cipher(CipherError),
    NotActive,
    AlreadyActive,
    WeakPassword,
    PasswordRequired,
    InvalidPath,
    /// The engine may not enter the folder or read the file.
    AccessDenied,
    PathNotFound,
    InvalidRequest(&'static str),
    KeyNotFound,
    KeyExists,
    JobNotFound,
}

impl ApiError {
    pub fn code(&self) -> &'static str {
        self.status_and_code().1
    }

    fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Cipher(error) => (cipher_status(error), error.code()),
            Self::NotActive => (StatusCode::CONFLICT, "not_active"),
            Self::AlreadyActive => (StatusCode::CONFLICT, "already_active"),
            Self::WeakPassword => (StatusCode::BAD_REQUEST, "weak_password"),
            Self::PasswordRequired => (StatusCode::BAD_REQUEST, "password_required"),
            Self::InvalidPath => (StatusCode::BAD_REQUEST, "invalid_path"),
            Self::AccessDenied => (StatusCode::FORBIDDEN, "access_denied"),
            Self::PathNotFound => (StatusCode::NOT_FOUND, "path_not_found"),
            Self::InvalidRequest(code) => (StatusCode::BAD_REQUEST, code),
            Self::KeyNotFound => (StatusCode::NOT_FOUND, "key_not_found"),
            Self::KeyExists => (StatusCode::CONFLICT, "key_exists"),
            Self::JobNotFound => (StatusCode::NOT_FOUND, "job_not_found"),
        }
    }
}

fn cipher_status(error: &CipherError) -> StatusCode {
    match error {
        CipherError::WrongPassword => StatusCode::FORBIDDEN,
        CipherError::TargetExists(_) => StatusCode::CONFLICT,
        CipherError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        CipherError::Io(_) | CipherError::Pgp(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// Why a path could not be reached.
pub fn unreachable(error: &io::Error) -> ApiError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => ApiError::AccessDenied,
        io::ErrorKind::NotFound => ApiError::PathNotFound,
        _ => ApiError::InvalidPath,
    }
}

impl From<CipherError> for ApiError {
    fn from(error: CipherError) -> Self {
        Self::Cipher(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            if let Self::Cipher(error) = &self {
                eprintln!("<3>{error}");
            }
        }
        (status, Json(json!({ "error": code }))).into_response()
    }
}

#[cfg(test)]
#[path = "../../tests/service/error.rs"]
mod tests;
