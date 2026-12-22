use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::RngExt;

use crate::error::{CipherError, Result};

/// How a caller follows and stops a running operation. The progress receives the bytes done and
/// the bytes of the whole operation.
pub struct Control<'a> {
    progress: &'a (dyn Fn(u64, u64) + Sync),
    cancel: &'a AtomicBool,
}

impl<'a> Control<'a> {
    pub fn new(progress: &'a (dyn Fn(u64, u64) + Sync), cancel: &'a AtomicBool) -> Self {
        Self { progress, cancel }
    }

    pub(crate) fn report(&self, done: u64, total: u64) {
        (self.progress)(done, total);
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Maps an error raised while the operation was being cancelled to `Cancelled`.
    pub(crate) fn settle<T>(&self, result: Result<T>) -> Result<T> {
        match result {
            Err(_) if self.cancelled() => Err(CipherError::Cancelled),
            other => other,
        }
    }
}

/// Reads a stream, reporting the progress and stopping when cancelled. `done` starts at the work
/// already finished by an earlier step of the same operation.
pub(crate) struct ProgressReader<'a, R> {
    inner: R,
    done: u64,
    total: u64,
    control: &'a Control<'a>,
}

impl<'a, R> ProgressReader<'a, R> {
    pub(crate) fn new(inner: R, done: u64, total: u64, control: &'a Control<'a>) -> Self {
        Self {
            inner,
            done,
            total,
            control,
        }
    }
}

impl<R> std::fmt::Debug for ProgressReader<'_, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgressReader")
            .field("done", &self.done)
            .field("total", &self.total)
            .finish()
    }
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.control.cancelled() {
            return Err(io::Error::other("cancelled"));
        }
        let count = self.inner.read(buf)?;
        self.done += count as u64;
        self.control.report(self.done.min(self.total), self.total);
        Ok(count)
    }
}

/// A file next to its final destination, removed unless `persist` moves it there.
pub(crate) struct TempFile {
    path: PathBuf,
    persisted: bool,
}

impl TempFile {
    pub(crate) fn beside(target: &Path) -> Result<(Self, File)> {
        let directory = target.parent().unwrap_or(Path::new("."));
        // A short prefix of the name keeps the temporary name within the 255 bytes of a file name.
        let name: String = target
            .file_name()
            .ok_or_else(|| CipherError::NotAFile(target.to_path_buf()))?
            .to_string_lossy()
            .chars()
            .take(64)
            .collect();
        let suffix: u64 = rand::rng().random();
        let path = directory.join(format!(".{name}.{suffix:016x}.part"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok((
            Self {
                path,
                persisted: false,
            },
            file,
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Moves the file to `target`, replacing what is there.
    pub(crate) fn replace(mut self, target: &Path) -> Result<()> {
        File::open(&self.path)?.sync_all()?;
        fs::rename(&self.path, target)?;
        self.persisted = true;
        sync_parent(target);
        Ok(())
    }

    /// Moves the file to `target`, refusing to replace a file that is already there.
    pub(crate) fn persist(mut self, target: &Path) -> Result<()> {
        File::open(&self.path)?.sync_all()?;
        match fs::hard_link(&self.path, target) {
            Ok(()) => fs::remove_file(&self.path)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CipherError::TargetExists(target.to_path_buf()));
            }
            // Some file systems, such as exFAT, have no hard links.
            Err(_) => {
                if target.symlink_metadata().is_ok() {
                    return Err(CipherError::TargetExists(target.to_path_buf()));
                }
                fs::rename(&self.path, target)?;
            }
        }
        self.persisted = true;
        sync_parent(target);
        Ok(())
    }
}

fn sync_parent(target: &Path) {
    if let Some(directory) = target.parent() {
        if let Ok(directory) = File::open(directory) {
            let _ = directory.sync_all();
        }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Opens a regular file, refusing links and special files.
pub(crate) fn open_source(path: &Path) -> Result<(File, fs::Metadata)> {
    let metadata = path.symlink_metadata()?;
    if !metadata.file_type().is_file() {
        return Err(CipherError::NotAFile(path.to_path_buf()));
    }
    Ok((File::open(path)?, metadata))
}

/// Gives the new file the permissions and, where allowed, the owner of the original.
/// Gives the result the owner and the permissions of the source. Without the right to give the
/// file away, the group is kept at least, since it grants the access on the data disks. Setuid and
/// setgid bits are not copied.
pub(crate) fn copy_attributes(from: &fs::Metadata, to: &Path) -> Result<()> {
    if std::os::unix::fs::chown(to, Some(from.uid()), Some(from.gid())).is_err() {
        let _ = std::os::unix::fs::chown(to, None, Some(from.gid()));
    }
    fs::set_permissions(to, fs::Permissions::from_mode(from.mode() & 0o1777))?;
    Ok(())
}

pub(crate) fn refuse_existing(target: &Path) -> Result<()> {
    if target.symlink_metadata().is_ok() {
        return Err(CipherError::TargetExists(target.to_path_buf()));
    }
    Ok(())
}
