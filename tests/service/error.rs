use super::*;

#[test]
fn answers_each_refusal_with_its_status_and_code() {
    let cases = [
        (ApiError::NotActive, StatusCode::CONFLICT, "not_active"),
        (
            ApiError::AlreadyActive,
            StatusCode::CONFLICT,
            "already_active",
        ),
        (
            ApiError::WeakPassword,
            StatusCode::BAD_REQUEST,
            "weak_password",
        ),
        (
            ApiError::PasswordRequired,
            StatusCode::BAD_REQUEST,
            "password_required",
        ),
        (
            ApiError::InvalidPath,
            StatusCode::BAD_REQUEST,
            "invalid_path",
        ),
        (
            unreachable(&io::ErrorKind::PermissionDenied.into()),
            StatusCode::FORBIDDEN,
            "access_denied",
        ),
        (
            unreachable(&io::ErrorKind::NotFound.into()),
            StatusCode::NOT_FOUND,
            "path_not_found",
        ),
        (
            unreachable(&io::ErrorKind::NotADirectory.into()),
            StatusCode::BAD_REQUEST,
            "invalid_path",
        ),
        (
            ApiError::InvalidRequest("too_many_files"),
            StatusCode::BAD_REQUEST,
            "too_many_files",
        ),
        (
            ApiError::KeyNotFound,
            StatusCode::NOT_FOUND,
            "key_not_found",
        ),
        (ApiError::KeyExists, StatusCode::CONFLICT, "key_exists"),
        (
            ApiError::JobNotFound,
            StatusCode::NOT_FOUND,
            "job_not_found",
        ),
        (
            CipherError::WrongPassword.into(),
            StatusCode::FORBIDDEN,
            "wrong_password",
        ),
        (
            CipherError::TargetExists("/srv/storage/a".into()).into(),
            StatusCode::CONFLICT,
            "target_exists",
        ),
        (
            CipherError::TooLarge.into(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
        ),
        (
            CipherError::Damaged.into(),
            StatusCode::BAD_REQUEST,
            "damaged",
        ),
        (
            CipherError::from(io::Error::other("disk gone")).into(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "io",
        ),
    ];
    for (error, status, code) in cases {
        assert_eq!(error.code(), code);
        assert_eq!(error.into_response().status(), status, "{code}");
    }
}
