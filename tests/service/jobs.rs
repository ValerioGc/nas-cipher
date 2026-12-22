use std::fs;

use super::*;
use crate::support::TempDir;

const WAIT: Duration = Duration::from_secs(30);

/// Writes each file name into a `.done` file beside it, leaves `skip` files alone and fails on
/// `bad` files.
#[derive(Default)]
struct Mark {
    finished: Arc<AtomicUsize>,
}

impl Work for Mark {
    fn run(&self, path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str> {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        control.report(5, 10);
        control.report(10, 10);
        if name.starts_with("skip") {
            return Ok(None);
        }
        if name.starts_with("bad") {
            return Err("damaged");
        }
        let written = path.with_extension("done");
        fs::write(&written, name).map_err(|_| "io")?;
        Ok(Some(written))
    }

    fn finish(&self) {
        self.finished.fetch_add(1, Ordering::Relaxed);
    }
}

/// Waits until the operation is cancelled.
struct Hold;

impl Work for Hold {
    fn run(&self, _path: &Path, control: &Control<'_>) -> Result<Option<PathBuf>, &'static str> {
        let started = Instant::now();
        while !control.cancelled() {
            assert!(started.elapsed() < WAIT, "never cancelled");
            thread::sleep(Duration::from_millis(5));
        }
        Err("cancelled")
    }
}

fn finished(job: &Job) -> Report {
    let started = Instant::now();
    loop {
        let report = job.report();
        if report.state != JobState::Running {
            return report;
        }
        assert!(started.elapsed() < WAIT, "the operation did not end");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn reports_what_happened_to_each_file() {
    let dir = TempDir::new();
    let files: Vec<PathBuf> = ["a.txt", "bad.txt", "skip.txt", "b.txt"]
        .iter()
        .map(|name| dir.file(name, b"x"))
        .collect();
    let jobs = Jobs::default();
    let work = Mark::default();
    let finish_calls = work.finished.clone();

    let job = jobs.start(Action::Seal, files.clone(), 40, work);
    let report = finished(&job);

    assert_eq!(report.state, JobState::Done);
    assert_eq!(report.action, Action::Seal);
    assert_eq!((report.files_total, report.files_done), (4, 4));
    assert_eq!((report.bytes_total, report.bytes_done), (40, 40));
    assert_eq!(report.skipped, 1);
    let mut written = report.written.clone();
    written.sort();
    assert_eq!(
        written,
        [dir.path().join("a.done"), dir.path().join("b.done")]
    );
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].path, files[1]);
    assert_eq!(report.failures[0].error, "damaged");
    assert_eq!(finish_calls.load(Ordering::Relaxed), 1);
}

#[test]
fn stops_when_cancelled_without_counting_failures() {
    let jobs = Jobs::default();
    let files = vec![PathBuf::from("/one"), PathBuf::from("/two")];
    let job = jobs.start(Action::Open, files, 0, Hold);

    job.cancel();
    let report = finished(&job);

    assert_eq!(report.state, JobState::Cancelled);
    assert!(report.failures.is_empty());
    assert!(report.written.is_empty());
}

#[test]
fn finishes_at_once_without_files() {
    let jobs = Jobs::default();
    let report = finished(&jobs.start(Action::Seal, Vec::new(), 0, Mark::default()));
    assert_eq!(report.state, JobState::Done);
    assert_eq!(report.files_total, 0);
}

#[test]
fn lists_operations_and_forgets_those_finished_long_ago() {
    let jobs = Jobs::default();
    let first = jobs.start(Action::Seal, Vec::new(), 0, Mark::default());
    finished(&first);
    let second = jobs.start(Action::Open, Vec::new(), 0, Mark::default());
    finished(&second);

    let ids: Vec<u64> = jobs.reports().iter().map(|report| report.id).collect();
    assert_eq!(ids, [first.id, second.id]);
    assert!(second.id > first.id);
    assert!(jobs.get(first.id).is_some());
    assert!(jobs.get(second.id + 1).is_none());

    first.outcome().finished = Instant::now().checked_sub(KEEP_FINISHED_FOR * 2);
    finished(&jobs.start(Action::Seal, Vec::new(), 0, Mark::default()));
    assert!(jobs.get(first.id).is_none());
    assert!(jobs.get(second.id).is_some());
}
