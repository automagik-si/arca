//! What a pool keeps on the host: one line per job in `jobs.jsonl`, each job machine's packed runner output and
//! `_diag` in its own folder, and the id of each open GitHub session. Folders are 0700 and files 0600: root reads them,
//! nobody else. Logs older than the pool's `logDays` are deleted.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// `jobs.jsonl` is set aside as `jobs.jsonl.1` past this size.
const JOBS_MAX: u64 = 16 * 1024 * 1024;

/// One finished machine: the job it ran, if any, and how it went.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobRecord {
    pub runner: String,
    pub class: String,
    /// The launcher that made the machine, when it identifies itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launcher: Option<String>,
    pub repository: String,
    pub workflow_ref: String,
    pub run_id: i64,
    pub job_id: String,
    pub job_name: String,
    pub event: String,
    /// GitHub's word: `succeeded`, `failed`, `canceled`; empty when the machine ran no job.
    pub result: String,
    pub queued_at: String,
    pub assigned_at: String,
    pub finished_at: String,
    /// From GitHub's queue time to the runner's assignment, in seconds.
    pub queue_seconds: Option<f64>,
    /// From the machine's create to its runner's start, in seconds.
    pub boot_seconds: Option<f64>,
    /// From `runner_start_ms` (the launcher's successful start) to GitHub's job assignment, in seconds.
    /// Absent if either timestamp is missing or the assignment predates the machine or the runner start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_seconds: Option<f64>,
    /// From the machine's create to its delete, in seconds.
    pub machine_seconds: f64,
    pub runner_exit: Option<i64>,
    /// Where the logs are, relative to the pool's folder.
    pub logs: Option<String>,
    /// Why the machine ended without a job, or what failed around it.
    pub note: Option<String>,
}

/// An open message session of a scale set, as `sessions/<scaleSetId>/session.json` keeps it until the session is
/// closed: a run that ended without closing it leaves the file, and the next one closes the session by its id. It
/// holds the ids alone, never the session's queue token or any other credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSession {
    pub scale_set_id: u64,
    pub session_id: String,
}

/// Whether a session's id is one part of a URL's path as it is: no `.` or `..`, and no `/`, `?`, `#`, white space or
/// control character, nor a `\` or `%`, which a URL may read as one of them.
fn path_part(id: &str) -> bool {
    !matches!(id, "" | "." | "..")
        && !id.chars().any(|c| {
            matches!(c, '/' | '?' | '#' | '\\' | '%') || c.is_whitespace() || c.is_ascii_control()
        })
}

/// The pool's folder on the host.
#[derive(Debug, Clone)]
pub struct Recorder {
    dir: PathBuf,
    keep: Duration,
}

impl Recorder {
    /// The recorder of the pool whose folder is `dir`, keeping logs `days` days. The folder is made 0700.
    pub fn open(dir: PathBuf, days: u32) -> std::io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(Self {
            dir,
            keep: Duration::from_secs(u64::from(days) * 86_400),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Appends one job line.
    pub fn job(&self, record: &JobRecord) -> std::io::Result<()> {
        let path = self.dir.join("jobs.jsonl");
        if fs::metadata(&path).is_ok_and(|meta| meta.len() > JOBS_MAX) {
            fs::rename(&path, self.dir.join("jobs.jsonl.1"))?;
        }
        let mut line = serde_json::to_vec(record).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&line)
    }

    /// Keeps one machine's packed logs. Returns their path relative to the pool's folder.
    pub fn logs(&self, runner: &str, bytes: &[u8]) -> std::io::Result<String> {
        let folder = self.dir.join("logs").join(runner);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&folder)?;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(folder.join("logs.tar.gz"))?;
        file.write_all(bytes)?;
        Ok(format!("logs/{runner}/logs.tar.gz"))
    }

    fn session_file(&self, scale_set: u64) -> PathBuf {
        self.dir
            .join("sessions")
            .join(scale_set.to_string())
            .join("session.json")
    }

    /// Keeps the open session of a scale set, in place of the one kept before. The file is whole or absent after a
    /// crash.
    pub fn save_session(&self, session: &SavedSession) -> std::io::Result<()> {
        let path = self.session_file(session.scale_set_id);
        let folder = path.parent().unwrap_or(&self.dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
        let bytes = serde_json::to_vec(session).map_err(std::io::Error::other)?;
        let part = path.with_extension("json.part");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&part)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&part, &path)?;
        fs::File::open(folder)?.sync_all()
    }

    /// The session kept for a scale set: one that was not closed. A file that cannot be read as one is none, and so is
    /// one whose id could not be a part of the path it is closed by.
    pub fn saved_session(&self, scale_set: u64) -> Option<SavedSession> {
        let bytes = fs::read(self.session_file(scale_set)).ok()?;
        serde_json::from_slice::<SavedSession>(&bytes)
            .ok()
            .filter(|saved| saved.scale_set_id == scale_set && path_part(&saved.session_id))
    }

    /// Forgets the session kept for a scale set, once it is closed.
    pub fn forget_session(&self, scale_set: u64) -> std::io::Result<()> {
        match fs::remove_file(self.session_file(scale_set)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Deletes the logs older than the pool keeps them. Returns how many folders went.
    pub fn sweep(&self) -> usize {
        let Ok(entries) = fs::read_dir(self.dir.join("logs")) else {
            return 0;
        };
        let now = SystemTime::now();
        let mut removed = 0;
        for entry in entries.flatten() {
            let old = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age > self.keep);
            if old && fs::remove_dir_all(entry.path()).is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn launcher_and_connect_seconds_are_optional_json_fields() {
        let record = JobRecord::default();
        let json = serde_json::to_value(&record).expect("serialize job record");
        assert!(json.get("launcher").is_none());
        assert!(json.get("connectSeconds").is_none());

        let json = serde_json::to_value(JobRecord {
            launcher: Some("firecracker".to_string()),
            connect_seconds: Some(0.25),
            ..record
        })
        .expect("serialize job record");
        assert_eq!(json["launcher"], "firecracker");
        assert_eq!(json["connectSeconds"], 0.25);
    }

    #[test]
    fn an_open_session_is_kept_whole_private_and_without_a_token() {
        let dir = std::env::temp_dir().join(format!("arca-runners-session-{}", std::process::id()));
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        let session = |scale_set_id, session_id: &str| SavedSession {
            scale_set_id,
            session_id: session_id.to_string(),
        };
        assert_eq!(recorder.saved_session(7), None);
        recorder.forget_session(7).expect("nothing to forget");
        recorder.save_session(&session(7, "first")).expect("save");
        recorder
            .save_session(&session(7, "second"))
            .expect("replace");
        recorder.save_session(&session(8, "other")).expect("save");
        assert_eq!(recorder.saved_session(7), Some(session(7, "second")));
        let path = dir.join("sessions/7/session.json");
        let kept: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("file")).expect("json");
        assert_eq!(
            kept,
            serde_json::json!({ "scaleSetId": 7, "sessionId": "second" })
        );
        let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("folder")), 0o700);
        assert!(!path.with_extension("json.part").exists());
        recorder.forget_session(7).expect("forget");
        assert_eq!(recorder.saved_session(7), None);
        assert_eq!(recorder.saved_session(8), Some(session(8, "other")));
        // A damaged file, or one of another scale set, names no session to close.
        fs::write(&path, "{").expect("damage");
        assert_eq!(recorder.saved_session(7), None);
        fs::write(&path, r#"{"scaleSetId":8,"sessionId":"other"}"#).expect("another's");
        assert_eq!(recorder.saved_session(7), None);
        // An id that would change the address of the call that closes it.
        for id in [
            "", ".", "..", "a/b", "../8", "a\\b", "%2e%2e", "a?b", "a#b", "a b", "a\u{a0}b", "a\n",
            "a\0", "a\u{7f}",
        ] {
            recorder.save_session(&session(7, id)).expect("save");
            assert_eq!(recorder.saved_session(7), None, "{id:?}");
        }
        let id = "0b9d5c1e-2f34-4a56-8b78-9c0d1e2f3a4b";
        recorder.save_session(&session(7, id)).expect("save");
        assert_eq!(recorder.saved_session(7), Some(session(7, id)));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn logs_and_jobs_are_private_to_root() {
        let dir = std::env::temp_dir().join(format!("arca-runners-record-{}", std::process::id()));
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        let path = recorder.logs("r-1", b"packed").expect("logs");
        recorder
            .job(&JobRecord {
                runner: "r-1".to_string(),
                logs: Some(path.clone()),
                ..JobRecord::default()
            })
            .expect("job");
        let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("logs/r-1")), 0o700);
        assert_eq!(mode(&dir.join(&path)), 0o600);
        assert_eq!(mode(&dir.join("jobs.jsonl")), 0o600);
        assert_eq!(recorder.sweep(), 0);
        let _ = fs::remove_dir_all(dir);
    }
}
