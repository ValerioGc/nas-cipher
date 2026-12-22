use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

use super::routes::{KEY_FILE_TYPE, MAX_INSPECTED};
use super::*;
use crate::support::{TempDir, PASSWORD};

const OTHER_PASSWORD: &str = "another long password";
const ZERO_WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    abandon abandon abandon abandon art";

struct Reply {
    status: StatusCode,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    fn error(&self) -> String {
        self.json()["error"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

struct Service {
    dir: TempDir,
    state: Arc<ServiceState>,
}

impl Service {
    fn new() -> Self {
        let dir = TempDir::new();
        fs::create_dir(dir.path().join("storage")).expect("storage");
        let state = Arc::new(ServiceState::new(
            dir.path().join("keys"),
            dir.path().join("storage"),
        ));
        Self { dir, state }
    }

    /// An activated service, with the words of its recovery key.
    async fn active() -> (Self, String) {
        let service = Self::new();
        let reply = service
            .call("POST", "/activate", json!({ "password": PASSWORD }))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED);
        let words = reply.json()["words"]
            .as_array()
            .expect("words")
            .iter()
            .map(|word| word.as_str().expect("a word"))
            .collect::<Vec<_>>()
            .join(" ");
        (service, words)
    }

    fn storage(&self, name: &str) -> String {
        self.dir
            .path()
            .join("storage")
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    fn file(&self, name: &str, content: &[u8]) -> String {
        self.dir.file(&format!("storage/{name}"), content);
        self.storage(name)
    }

    async fn call(&self, method: &str, uri: &str, body: Value) -> Reply {
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .expect("request");
        let response = router(self.state.clone())
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Reply {
            status,
            content_type,
            body,
        }
    }

    async fn get(&self, uri: &str) -> Reply {
        self.call("GET", uri, Value::Null).await
    }

    /// Starts an operation and waits for its end.
    async fn job(&self, request: Value) -> Value {
        let started = self.call("POST", "/jobs", request).await;
        assert_eq!(started.status, StatusCode::ACCEPTED, "{:?}", started.json());
        let id = started.json()["id"].as_u64().expect("id");
        let since = Instant::now();
        loop {
            let report = self.get(&format!("/jobs/{id}")).await.json();
            if report["state"] != "running" {
                return report;
            }
            assert!(since.elapsed() < Duration::from_secs(30), "never finished");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn refuses_work_before_activation() {
    let service = Service::new();

    let health = service.get("/health").await.json();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    let status = service.get("/status").await.json();
    assert_eq!(status["active"], false);
    assert_eq!(status["recovery"], Value::Null);
    assert_eq!(status["rules"], json!([]));

    let path = service.file("a.txt", b"a");
    for (method, uri, body) in [
        ("POST", "/inspect", json!({ "paths": [path] })),
        ("POST", "/recovery/check", json!({ "words": ZERO_WORDS })),
        ("PUT", "/rules/photos", json!({ "password": PASSWORD })),
        ("POST", "/preview", json!({ "path": path })),
        (
            "POST",
            "/jobs",
            json!({ "action": "seal", "paths": [path], "lock": { "kind": "default" } }),
        ),
    ] {
        let reply = service.call(method, uri, body).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{uri}");
        assert_eq!(reply.error(), "not_active", "{uri}");
    }
}

#[tokio::test]
async fn activates_once_and_checks_the_recovery_words() {
    let service = Service::new();
    let weak = service
        .call("POST", "/activate", json!({ "password": "short" }))
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);
    assert_eq!(weak.error(), "weak_password");

    let reply = service
        .call("POST", "/activate", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let created = reply.json();
    let words: Vec<&str> = created["words"]
        .as_array()
        .expect("words")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(words.len(), 24);
    let status = service.get("/status").await.json();
    assert_eq!(status["active"], true);
    assert_eq!(status["recovery"], created["recovery"]);

    let again = service
        .call("POST", "/activate", json!({ "password": PASSWORD }))
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.error(), "already_active");

    let words = words.join(" ");
    let right = service
        .call("POST", "/recovery/check", json!({ "words": words }))
        .await;
    assert_eq!(right.status, StatusCode::NO_CONTENT);
    let other = service
        .call("POST", "/recovery/check", json!({ "words": ZERO_WORDS }))
        .await;
    assert_eq!(other.error(), "phrase_mismatch");
    let nonsense = service
        .call("POST", "/recovery/check", json!({ "words": "not words" }))
        .await;
    assert_eq!(nonsense.status, StatusCode::BAD_REQUEST);
    assert_eq!(nonsense.error(), "invalid_phrase");
}

#[tokio::test]
async fn hands_out_the_key_files_for_gnupg() {
    let (service, words) = Service::active().await;
    let private_block = "-----BEGIN PGP PRIVATE KEY BLOCK-----";

    let recovery = service
        .call("POST", "/recovery/key-file", json!({ "words": words }))
        .await;
    assert_eq!(recovery.status, StatusCode::OK);
    assert_eq!(recovery.content_type.as_deref(), Some(KEY_FILE_TYPE));
    assert!(String::from_utf8_lossy(&recovery.body).starts_with(private_block));

    let default = service.get("/keys/default/key-file").await;
    assert_eq!(default.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&default.body).starts_with(private_block));

    for name in ["recovery", "rule-missing"] {
        let missing = service.get(&format!("/keys/{name}/key-file")).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{name}");
        assert_eq!(missing.error(), "key_not_found");
    }
}

#[tokio::test]
async fn changes_the_password_of_a_key() {
    let (service, _) = Service::active().await;
    let change = |current: &str, new: &str| json!({ "current": current, "new": new });

    let weak = service
        .call("POST", "/keys/default/password", change(PASSWORD, "short"))
        .await;
    assert_eq!(weak.error(), "weak_password");
    let wrong = service
        .call(
            "POST",
            "/keys/default/password",
            change(OTHER_PASSWORD, OTHER_PASSWORD),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong.error(), "wrong_password");
    assert_eq!(service.state.throttle.delay(), Duration::from_secs(1));
    service.state.throttle.succeeded();

    let changed = service
        .call(
            "POST",
            "/keys/default/password",
            change(PASSWORD, OTHER_PASSWORD),
        )
        .await;
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    let key = service.state.store.secret(DEFAULT_KEY).unwrap().unwrap();
    assert!(crate::keys::UnlockedKey::unlock(&key, &OTHER_PASSWORD.into()).is_ok());

    let missing = service
        .call(
            "POST",
            "/keys/rule-none/password",
            change(PASSWORD, OTHER_PASSWORD),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn creates_and_removes_the_keys_of_rules() {
    let (service, _) = Service::active().await;
    let password = |password: &str| json!({ "password": password });

    let weak = service
        .call("PUT", "/rules/photos", password("short"))
        .await;
    assert_eq!(weak.error(), "weak_password");
    let created = service
        .call("PUT", "/rules/photos", password(PASSWORD))
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let again = service
        .call("PUT", "/rules/photos", password(PASSWORD))
        .await;
    assert_eq!(again.error(), "key_exists");
    let invalid = service
        .call("PUT", "/rules/Not%20Valid", password(PASSWORD))
        .await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.error(), "invalid_key_name");
    assert_eq!(
        service.get("/status").await.json()["rules"],
        json!(["photos"])
    );

    let wrong = service
        .call("DELETE", "/rules/photos", password(OTHER_PASSWORD))
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    service.state.throttle.succeeded();
    let removed = service
        .call("DELETE", "/rules/photos", password(PASSWORD))
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = service
        .call("DELETE", "/rules/photos", password(PASSWORD))
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(service.get("/status").await.json()["rules"], json!([]));
}

#[tokio::test]
async fn seals_previews_and_opens_files_with_the_default_key() {
    let (service, _) = Service::active().await;
    fs::create_dir(service.dir.path().join("storage/docs")).expect("folder");
    let first = service.file("docs/a.txt", b"first");
    let second = service.file("docs/b.txt", b"second");

    let sealed = service
        .job(json!({
            "action": "seal",
            "paths": [service.storage("docs")],
            "lock": { "kind": "default" },
        }))
        .await;
    assert_eq!(sealed["state"], "done");
    assert_eq!(sealed["files_total"], 2);
    assert_eq!(sealed["bytes_total"], 22);
    assert_eq!(sealed["failures"], json!([]));
    let first_sealed = format!("{first}.gpg");
    assert!(!Path::new(&first).exists());
    assert!(Path::new(&first_sealed).exists());

    let plain = service.file("plain.txt", b"plain");
    let damaged = service.file("damaged.gpg", &[0xc3, 0x01, 0x02]);
    let inspected = service
        .call(
            "POST",
            "/inspect",
            json!({ "paths": [first_sealed, plain, damaged, "/etc/passwd", service.storage("gone")] }),
        )
        .await
        .json();
    let states: Vec<&Value> = inspected
        .as_array()
        .expect("list")
        .iter()
        .map(|entry| &entry["state"])
        .collect();
    assert_eq!(
        states,
        ["encrypted", "plain", "damaged", "unreadable", "unreadable"]
    );
    assert_eq!(inspected[0]["lock"], json!({ "kind": "default" }));
    assert_eq!(inspected[0]["path"], json!(first_sealed));
    assert_eq!(inspected[3]["error"], "invalid_path");
    assert_eq!(inspected[4]["error"], "io");

    let preview = |password: Option<&str>, remember: bool| json!({ "path": first_sealed, "password": password, "remember": remember });
    let required = service.call("POST", "/preview", preview(None, false)).await;
    assert_eq!(required.error(), "password_required");
    let wrong = service
        .call("POST", "/preview", preview(Some(OTHER_PASSWORD), false))
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    service.state.throttle.succeeded();
    let shown = service
        .call("POST", "/preview", preview(Some(PASSWORD), true))
        .await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.body, b"first");
    let remembered = service.call("POST", "/preview", preview(None, false)).await;
    assert_eq!(remembered.body, b"first");
    let forgotten = service.call("DELETE", "/remembered", Value::Null).await;
    assert_eq!(forgotten.status, StatusCode::NO_CONTENT);
    let again = service.call("POST", "/preview", preview(None, false)).await;
    assert_eq!(again.error(), "password_required");

    let opened = service
        .job(json!({
            "action": "open",
            "paths": [service.storage("docs"), service.storage("plain.txt")],
            "password": PASSWORD,
        }))
        .await;
    assert_eq!(opened["state"], "done");
    assert_eq!(opened["skipped"], 1);
    assert_eq!(opened["failures"], json!([]));
    assert_eq!(fs::read(&first).expect("opened"), b"first");
    assert_eq!(fs::read(&second).expect("opened"), b"second");
}

#[tokio::test]
async fn seals_copies_elsewhere_and_leaves_the_originals_alone() {
    let (service, _) = Service::active().await;
    fs::create_dir(service.dir.path().join("storage/backup")).expect("folder");
    let original = service.file("photo.jpg", b"photo");
    let ready = service.file("ready.txt", b"plain");
    let already = service
        .job(json!({ "action": "seal", "paths": [ready], "lock": { "kind": "default" } }))
        .await;
    assert_eq!(already["failures"], json!([]));
    let ready = format!("{ready}.gpg");
    let copy = service.storage("backup/photo.jpg.gpg");
    let copies = |copies: Value| json!({ "action": "copy", "copies": copies, "lock": { "kind": "default" } });

    let report = service
        .job(copies(json!([
            { "from": original, "to": copy },
            { "from": ready, "to": service.storage("backup/ready.txt.gpg") },
        ])))
        .await;
    assert_eq!(report["state"], "done");
    assert_eq!(report["action"], "seal");
    assert_eq!(report["written"], json!([copy]));
    assert_eq!(report["skipped"], 1);
    assert_eq!(fs::read(&original).expect("original kept"), b"photo");
    assert!(!Path::new(&service.storage("backup/ready.txt.gpg")).exists());
    let shown = service
        .call(
            "POST",
            "/preview",
            json!({ "path": copy, "password": PASSWORD }),
        )
        .await;
    assert_eq!(shown.body, b"photo");

    let again = service
        .job(copies(json!([{ "from": original, "to": copy }])))
        .await;
    assert_eq!(again["failures"][0]["error"], "target_exists");

    let refused = |copies_sent: Value| {
        let request = copies(copies_sent);
        let service = &service;
        async move { service.call("POST", "/jobs", request).await.error() }
    };
    assert_eq!(
        refused(json!([{ "from": original, "to": service.storage("backup/photo.jpg") }])).await,
        "invalid_path"
    );
    assert_eq!(
        refused(json!([{ "from": original, "to": service.storage("missing/photo.jpg.gpg") }]))
            .await,
        "invalid_path"
    );
    assert_eq!(
        refused(json!([{ "from": service.storage("backup"), "to": service.storage("b.gpg") }]))
            .await,
        "not_a_file"
    );
    assert_eq!(
        refused(json!([
            { "from": original, "to": service.storage("backup/one.gpg") },
            { "from": original, "to": service.storage("backup/two.gpg") },
        ]))
        .await,
        "duplicate_path"
    );
    assert_eq!(refused(json!([])).await, "too_many_files");
}

#[tokio::test]
async fn locks_files_with_their_own_password_and_opens_them_with_the_words() {
    let (service, words) = Service::active().await;
    let file = service.file("letter.txt", b"letter");
    let seal = |lock: Value| json!({ "action": "seal", "paths": [file], "lock": lock });

    let weak = service
        .call(
            "POST",
            "/jobs",
            seal(json!({ "kind": "password", "password": "short" })),
        )
        .await;
    assert_eq!(weak.error(), "weak_password");
    let no_rule = service
        .call(
            "POST",
            "/jobs",
            seal(json!({ "kind": "rule", "id": "none" })),
        )
        .await;
    assert_eq!(no_rule.status, StatusCode::NOT_FOUND);

    let sealed = service
        .job(seal(
            json!({ "kind": "password", "password": OTHER_PASSWORD }),
        ))
        .await;
    assert_eq!(sealed["state"], "done");
    let sealed_path = format!("{file}.gpg");
    let inspected = service
        .call("POST", "/inspect", json!({ "paths": [sealed_path] }))
        .await
        .json();
    assert_eq!(inspected[0]["lock"], json!({ "kind": "password" }));

    let nonsense = service
        .call(
            "POST",
            "/jobs",
            json!({ "action": "open", "paths": [sealed_path], "words": "not words" }),
        )
        .await;
    assert_eq!(nonsense.error(), "invalid_phrase");
    let other = service.file("other.txt", b"other");
    let sealed_default = service
        .job(json!({ "action": "seal", "paths": [other], "lock": { "kind": "default" } }))
        .await;
    assert_eq!(sealed_default["failures"], json!([]));

    let opened = service
        .job(json!({
            "action": "open",
            "paths": [sealed_path, format!("{other}.gpg")],
            "words": words,
        }))
        .await;
    assert_eq!(opened["state"], "done");
    assert_eq!(opened["failures"], json!([]));
    assert_eq!(fs::read(&file).expect("opened"), b"letter");
    assert_eq!(fs::read(&other).expect("opened"), b"other");
}

#[tokio::test]
async fn follows_and_cancels_operations() {
    let (service, _) = Service::active().await;
    let file = service.file("a.txt", b"a");

    let outside = service
        .call(
            "POST",
            "/jobs",
            json!({ "action": "open", "paths": ["/etc/passwd"] }),
        )
        .await;
    assert_eq!(outside.error(), "invalid_path");
    let paths: Vec<String> = (0..=MAX_INSPECTED).map(|_| file.clone()).collect();
    let too_many = service
        .call("POST", "/inspect", json!({ "paths": paths }))
        .await;
    assert_eq!(too_many.error(), "too_many_paths");

    let report = service
        .job(json!({ "action": "open", "paths": [file] }))
        .await;
    assert_eq!(report["skipped"], 1);
    let id = report["id"].as_u64().expect("id");
    let listed = service.get("/jobs").await.json();
    assert_eq!(listed[0]["id"], id);
    let cancelled = service
        .call("DELETE", &format!("/jobs/{id}"), Value::Null)
        .await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);

    let unknown = id + 1;
    let missing = service.get(&format!("/jobs/{unknown}")).await;
    assert_eq!(missing.error(), "job_not_found");
    let not_cancelled = service
        .call("DELETE", &format!("/jobs/{unknown}"), Value::Null)
        .await;
    assert_eq!(not_cancelled.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn serves_on_its_socket_and_removes_it_at_the_end() {
    let dir = TempDir::new();
    let config = Config {
        socket: dir.path().join("cipher.sock"),
        keys: dir.path().join("keys"),
        root: dir.path().to_path_buf(),
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(run(config.clone(), async {
        let _ = stopped.await;
    }));
    let since = Instant::now();
    while !config.socket.exists() {
        assert!(since.elapsed() < Duration::from_secs(10), "no socket");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let socket = config.socket.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let mut stream = UnixStream::connect(socket).expect("connected");
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: cipher\r\nConnection: close\r\n\r\n")
            .expect("sent");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).expect("answer");
        answer
    })
    .await
    .expect("joined");
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    let mode = fs::metadata(&config.socket)
        .expect("socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o666);

    stop.send(()).expect("stopped");
    server.await.expect("joined").expect("clean end");
    assert!(!config.socket.exists());

    fs::write(&config.socket, b"not a socket").expect("occupied");
    let occupied = run(config, std::future::pending()).await;
    assert!(occupied.unwrap_err().to_string().contains("occupied"));
}
