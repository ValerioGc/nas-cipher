use std::fs;
use std::path::{Component, Path, PathBuf};

use super::error::{unreachable, ApiError};

/// Highest number of files one operation may touch.
pub const MAX_FILES: usize = 100_000;

/// Resolves a path of the launcher inside the storage root. The last name is kept as it is, so a
/// link is refused later as not a file.
pub fn resolve(root: &Path, raw: &str) -> Result<PathBuf, ApiError> {
    let path = Path::new(raw);
    let plain = path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)));
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(ApiError::InvalidPath);
    };
    if !plain {
        return Err(ApiError::InvalidPath);
    }
    let root = fs::canonicalize(root).map_err(|error| unreachable(&error))?;
    let parent = fs::canonicalize(parent).map_err(|error| unreachable(&error))?;
    if !parent.starts_with(&root) {
        return Err(ApiError::InvalidPath);
    }
    Ok(parent.join(name))
}

/// The regular files under the selected paths, without following links and without the temporary
/// files of the engine.
pub fn files(selected: &[PathBuf]) -> Result<Vec<PathBuf>, ApiError> {
    files_within(selected, MAX_FILES)
}

fn files_within(selected: &[PathBuf], limit: usize) -> Result<Vec<PathBuf>, ApiError> {
    let mut found = Vec::new();
    let mut pending: Vec<PathBuf> = selected.iter().rev().cloned().collect();
    while let Some(path) = pending.pop() {
        let Ok(metadata) = path.symlink_metadata() else {
            continue;
        };
        if metadata.is_dir() {
            let mut children: Vec<PathBuf> = fs::read_dir(&path)
                .map_err(|error| unreachable(&error))?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .collect();
            children.sort();
            pending.extend(children.into_iter().rev());
        } else if metadata.is_file() && !is_temporary(&path) {
            found.push(path);
            if found.len() > limit {
                return Err(ApiError::InvalidRequest("too_many_files"));
            }
        }
    }
    Ok(found)
}

fn is_temporary(path: &Path) -> bool {
    path.file_name()
        .map(|name| name.to_string_lossy())
        .is_some_and(|name| name.starts_with('.') && name.ends_with(".part"))
}

#[cfg(test)]
#[path = "../../tests/service/paths.rs"]
mod tests;
