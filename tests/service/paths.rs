use std::os::unix::fs::{symlink, PermissionsExt};

use super::*;
use crate::support::TempDir;

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn resolves_a_path_inside_the_root() {
    let root = TempDir::new();
    fs::create_dir(root.path().join("docs")).expect("folder");
    let raw = text(&root.path().join("docs/new.txt"));

    let resolved = resolve(root.path(), &raw).expect("inside the root");

    let canonical = fs::canonicalize(root.path()).expect("canonical root");
    assert_eq!(resolved, canonical.join("docs/new.txt"));
}

#[test]
fn refuses_paths_outside_the_root_or_not_plain() {
    let root = TempDir::new();
    let other = TempDir::new();
    fs::create_dir(root.path().join("docs")).expect("folder");
    symlink(other.path(), root.path().join("escape")).expect("link");
    let base = text(root.path());

    for raw in [
        "relative/file".to_string(),
        "/".to_string(),
        format!("{base}/docs/../file"),
        format!("{base}/escape/file"),
        text(&other.path().join("file")),
    ] {
        assert!(
            matches!(resolve(root.path(), &raw), Err(ApiError::InvalidPath)),
            "{raw}"
        );
    }
}

#[test]
fn tells_a_folder_that_is_gone_from_one_that_is_closed() {
    let root = TempDir::new();
    let missing = text(&root.path().join("missing/file"));
    assert!(matches!(
        resolve(root.path(), &missing),
        Err(ApiError::PathNotFound)
    ));

    let closed = root.path().join("closed");
    fs::create_dir_all(closed.join("inner")).expect("folders");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("closed");
    // Root enters every folder.
    let enforced = fs::read_dir(&closed).is_err();
    let raw = text(&closed.join("inner/file"));
    let resolved = resolve(root.path(), &raw);
    let walked = files(std::slice::from_ref(&closed));
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).expect("open again");
    if enforced {
        assert!(matches!(resolved, Err(ApiError::AccessDenied)));
        assert!(matches!(walked, Err(ApiError::AccessDenied)));
    }
}

#[test]
fn walks_folders_in_order_without_following_links() {
    let root = TempDir::new();
    let outside = TempDir::new();
    outside.file("secret.txt", b"x");
    fs::create_dir_all(root.path().join("b/inner")).expect("folders");
    let first = root.file("a.txt", b"x");
    let nested = root.file("b/inner/c.txt", b"x");
    let second = root.file("b/z.txt", b"x");
    root.file("b/.z.txt.0011.part", b"x");
    symlink(outside.path(), root.path().join("b/link")).expect("link to a folder");
    symlink(&first, root.path().join("b/file-link")).expect("link to a file");

    let found = files(&[
        root.path().join("b"),
        first.clone(),
        root.path().join("gone"),
    ])
    .expect("walked");

    assert_eq!(found, [nested, second, first]);
}

#[test]
fn stops_at_the_limit_of_files() {
    let root = TempDir::new();
    for name in ["a", "b", "c"] {
        root.file(name, b"x");
    }
    let selected = [root.path().to_path_buf()];

    assert_eq!(files_within(&selected, 3).expect("within").len(), 3);
    assert!(matches!(
        files_within(&selected, 2),
        Err(ApiError::InvalidRequest("too_many_files"))
    ));
}
