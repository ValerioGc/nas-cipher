use super::*;

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn reads_the_version_and_the_paths_of_the_service() {
    assert!(matches!(parse(args(&["--version"])), Ok(Command::Version)));

    let Ok(Command::Serve(config)) = parse(args(&[
        "serve",
        "--listen",
        "/run/nas-cipher/cipher.sock",
        "--keys",
        "/var/lib/nas-cipher/keys",
        "--root",
        "/srv/storage",
    ])) else {
        panic!("a serve command");
    };
    assert_eq!(config.socket, PathBuf::from("/run/nas-cipher/cipher.sock"));
    assert_eq!(config.keys, PathBuf::from("/var/lib/nas-cipher/keys"));
    assert_eq!(config.root, PathBuf::from("/srv/storage"));
}

#[test]
fn refuses_incomplete_or_unknown_arguments() {
    let error = |list: &[&str]| match parse(args(list)) {
        Err(message) => message,
        Ok(_) => panic!("accepted {list:?}"),
    };
    assert_eq!(error(&[]), USAGE);
    assert_eq!(error(&["start"]), USAGE);
    assert_eq!(error(&["serve", "--listen", "/s"]), USAGE);
    assert!(error(&["serve", "--other", "x"]).contains("--other"));
    assert!(error(&["serve", "--keys"]).contains("--keys requires a path"));
    assert!(error(&["serve", "--root", ""]).contains("--root requires a path"));
}

#[tokio::test]
async fn ends_with_the_status_of_the_command() {
    assert_eq!(
        launch(args(&["--version"]), std::future::ready(())).await,
        0
    );
    assert_eq!(launch(args(&["start"]), std::future::ready(())).await, 2);

    let dir = std::env::temp_dir().join(format!("nas-cipher-main-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("folder");
    let occupied = dir.join("occupied.sock");
    std::fs::write(&occupied, b"not a socket").expect("occupied");
    let failed = launch(
        vec![
            "serve".into(),
            "--listen".into(),
            occupied.into_os_string(),
            "--keys".into(),
            dir.join("keys").into_os_string(),
            "--root".into(),
            dir.clone().into_os_string(),
        ],
        std::future::ready(()),
    )
    .await;
    std::fs::remove_dir_all(&dir).expect("cleaned");
    assert_eq!(failed, 1);
}
