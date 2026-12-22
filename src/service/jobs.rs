use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::Control;

const KEEP_FINISHED_FOR: Duration = Duration::from_secs(60 * 60);
const MAX_WORKERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Seal,
    Open,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Running,
    Done,
    Cancelled,
}

#[derive(Clone, Debug, Serialize)]
pub struct Failure {
    pub path: PathBuf,
    pub error: &'static str,
}

/// What the launcher shows of an operation.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub id: u64,
    pub action: Action,
    pub state: JobState,
    pub files_total: usize,
    pub files_done: usize,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub skipped: usize,
    pub written: Vec<PathBuf>,
    pub failures: Vec<Failure>,
}

/// The work done on each file of an operation.
pub trait Work: Send + Sync + 'static {
    /// Handles one file and returns the file written, nothing for a file left as it is (a file
    /// already encrypted when sealing, a plain one when opening), or the code of the failure.
    fn run(&self, path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str>;

    /// Called once, after the last file.
    fn finish(&self) {}
}

struct Outcome {
    state: JobState,
    skipped: usize,
    written: Vec<PathBuf>,
    failures: Vec<Failure>,
    finished: Option<Instant>,
}

pub struct Job {
    id: u64,
    action: Action,
    files: Vec<PathBuf>,
    bytes_total: u64,
    files_done: AtomicUsize,
    bytes_done: AtomicU64,
    cancel: AtomicBool,
    outcome: Mutex<Outcome>,
}

impl Job {
    pub fn report(&self) -> Report {
        let outcome = self.outcome();
        Report {
            id: self.id,
            action: self.action,
            state: outcome.state,
            files_total: self.files.len(),
            files_done: self.files_done.load(Ordering::Relaxed),
            bytes_total: self.bytes_total,
            bytes_done: self
                .bytes_done
                .load(Ordering::Relaxed)
                .min(self.bytes_total),
            skipped: outcome.skipped,
            written: outcome.written.clone(),
            failures: outcome.failures.clone(),
        }
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    fn outcome(&self) -> std::sync::MutexGuard<'_, Outcome> {
        self.outcome
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn finished_long_ago(&self) -> bool {
        self.outcome()
            .finished
            .is_some_and(|finished| finished.elapsed() > KEEP_FINISHED_FOR)
    }

    fn run(self: &Arc<Self>, work: &dyn Work) {
        let next = AtomicUsize::new(0);
        let workers = thread::available_parallelism()
            .map_or(1, |cores| cores.get().saturating_sub(1))
            .clamp(1, MAX_WORKERS)
            .min(self.files.len().max(1));
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| self.work_through(&next, work));
            }
        });
        work.finish();
        let mut outcome = self.outcome();
        outcome.state = if self.cancel.load(Ordering::Relaxed) {
            JobState::Cancelled
        } else {
            JobState::Done
        };
        outcome.finished = Some(Instant::now());
    }

    fn work_through(&self, next: &AtomicUsize, work: &dyn Work) {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return;
            }
            let Some(path) = self.files.get(next.fetch_add(1, Ordering::Relaxed)) else {
                return;
            };
            let last = AtomicU64::new(0);
            let progress = |done: u64, _total: u64| {
                let before = last.swap(done, Ordering::Relaxed);
                self.bytes_done
                    .fetch_add(done.saturating_sub(before), Ordering::Relaxed);
            };
            let control = Control::new(&progress, &self.cancel);
            let result = work.run(path, &control);
            let mut outcome = self.outcome();
            match result {
                Ok(Some(written)) => outcome.written.push(written),
                Ok(None) => outcome.skipped += 1,
                Err("cancelled") => {}
                Err(error) => outcome.failures.push(Failure {
                    path: path.clone(),
                    error,
                }),
            }
            self.files_done.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The operations of the service, the running ones and those finished in the last hour.
#[derive(Default)]
pub struct Jobs {
    next: AtomicU64,
    jobs: Mutex<HashMap<u64, Arc<Job>>>,
}

impl Jobs {
    pub fn start(
        &self,
        action: Action,
        files: Vec<PathBuf>,
        bytes_total: u64,
        work: impl Work,
    ) -> Arc<Job> {
        let job = Arc::new(Job {
            id: self.next.fetch_add(1, Ordering::Relaxed) + 1,
            action,
            files,
            bytes_total,
            files_done: AtomicUsize::new(0),
            bytes_done: AtomicU64::new(0),
            cancel: AtomicBool::new(false),
            outcome: Mutex::new(Outcome {
                state: JobState::Running,
                skipped: 0,
                written: Vec::new(),
                failures: Vec::new(),
                finished: None,
            }),
        });
        {
            let mut jobs = self.lock();
            jobs.retain(|_, job| !job.finished_long_ago());
            jobs.insert(job.id, job.clone());
        }
        let running = job.clone();
        thread::spawn(move || running.run(&work));
        job
    }

    pub fn get(&self, id: u64) -> Option<Arc<Job>> {
        self.lock().get(&id).cloned()
    }

    pub fn reports(&self) -> Vec<Report> {
        let mut reports: Vec<Report> = self.lock().values().map(|job| job.report()).collect();
        reports.sort_by_key(|report| report.id);
        reports
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Job>>> {
        self.jobs
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

#[cfg(test)]
#[path = "../../tests/service/jobs.rs"]
mod tests;
