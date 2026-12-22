use std::fs;
use std::path::{Component, Path, PathBuf};

use super::error::ApiError;

/// Highest number of files one operation may touch.
pub const MAX_FILES: usize = 100_000;

/// Turns a path sent by the launcher into a path inside the storage root. The folder is resolved
/// with its links, the last name is kept as it is, so a link is refused later as not a file.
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
    let root = fs::canonicalize(root).map_err(|_| ApiError::InvalidPath)?;
    let parent = fs::canonicalize(parent).map_err(|_| ApiError::InvalidPath)?;
    if !parent.starts_with(&root) {
        return Err(ApiError::InvalidPath);
    }
    Ok(parent.join(name))
}

/// The regular files under the selected paths, folders walked without following links.
/// Temporary files of the engine are left out.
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
                .map_err(|_| ApiError::InvalidPath)?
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
