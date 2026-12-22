//! What a pool keeps on the host: one line per job in `jobs.jsonl`, each job machine's packed runner output and
//! `_diag` in its own folder, a record of each job machine until it is over, and the id of each open GitHub session.
//! Beside the pools' folders is the drain mark: while it is there, this host is to take no new CI jobs. Folders are 0700
//! and files 0600: root reads them, nobody else. Logs older than the pool's `logDays` are deleted.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::scaleset::JobMessage;

/// `jobs.jsonl` is set aside as `jobs.jsonl.1` past this size.
const JOBS_MAX: u64 = 16 * 1024 * 1024;

/// The version of [`MachineRecord`] this build writes and reads.
pub const MACHINE_RECORD_V: u32 = 1;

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

/// A machine whose runner was started or is about to be, as `machines/<name>.json` keeps it until the machine is over.
/// It never holds the runner's configuration or any other credential.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineRecord {
    /// [`MACHINE_RECORD_V`].
    pub v: u32,
    pub name: String,
    /// The class's first label.
    pub scale_set: String,
    pub cpu: u32,
    pub memory_mib: u64,
    pub slot: u32,
    pub root: PathBuf,
    pub created_ms: u64,
    pub runner_start_ms: u64,
    pub runner_id: u64,
    pub mint_id: u64,
    /// The job the machine took, once GitHub said so, without its `acquire_job_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<JobMessage>,
}

/// What `machines/` holds.
#[derive(Debug, Default)]
pub struct MachineRecords {
    /// By name.
    pub machines: Vec<MachineRecord>,
    /// The names of the files that hold no record this build can read.
    pub unreadable: Vec<String>,
}

/// Whether a session's id is one part of a URL's path as it is: no `.` or `..`, and no `/`, `?`, `#`, white space or
/// control character, nor a `\` or `%`, which a URL may read as one of them. A machine's name is held to the same
/// before it names a file.
fn path_part(id: &str) -> bool {
    !matches!(id, "" | "." | "..")
        && !id.chars().any(|c| {
            matches!(c, '/' | '?' | '#' | '\\' | '%') || c.is_whitespace() || c.is_ascii_control()
        })
}

/// Makes the folder and what is missing above it, 0700.
fn private_folder(folder: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
}

fn sync_folder(folder: &Path) -> io::Result<()> {
    fs::File::open(folder)?.sync_all()
}

/// Deletes the file at `path`, when it is there, and syncs its folder, when that is there.
fn remove_synced(path: &Path) -> io::Result<()> {
    let absent_is_fine = |done: io::Result<()>| match done {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    absent_is_fine(fs::remove_file(path))?;
    absent_is_fine(path.parent().map_or(Ok(()), sync_folder))
}

/// Writes `bytes` as the file at `path`, whole or absent after a crash: a temporary file beside it, synced, renamed
/// into place, and the folder synced. The folder is made 0700 and the file 0600.
fn write_whole(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let folder = path.parent().unwrap_or_else(|| Path::new("."));
    private_folder(folder)?;
    let part = path.with_extension("json.part");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&part)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&part, path)?;
    sync_folder(folder)
}

/// The record in the file at `path`: one of this build's version, of the machine `name`.
fn read_machine(path: &Path, name: &str) -> io::Result<MachineRecord> {
    let invalid = |why| io::Error::new(io::ErrorKind::InvalidData, why);
    let record: MachineRecord = serde_json::from_slice(&fs::read(path)?)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if record.v != MACHINE_RECORD_V {
        return Err(invalid("a machine record of another version"));
    }
    if record.name != name {
        return Err(invalid("a machine record of another machine"));
    }
    Ok(record)
}

/// Writes a machine's record, without the job's `acquire_job_url`: it is not ours to keep.
fn write_machine(path: &Path, mut record: MachineRecord) -> io::Result<()> {
    if let Some(job) = &mut record.job {
        job.acquire_job_url.clear();
    }
    write_whole(
        path,
        &serde_json::to_vec(&record).map_err(io::Error::other)?,
    )
}

/// The `*.json` files of a `machines/` folder, by name and path. No folder holds none.
fn machine_files(folder: &Path) -> io::Result<Vec<(OsString, PathBuf)>> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            files.push((entry.file_name(), path));
        }
    }
    Ok(files)
}

/// The drain mark, in the folder that holds the pools' folders.
fn drain_mark(runners: &Path) -> PathBuf {
    runners.join("drain")
}

/// Sets or clears the mark that this host takes no new CI jobs. `runners` is `<stateDir>/runners`, the folder that holds
/// the pools' folders. Setting a mark that is set, or clearing one that is not, does nothing.
pub fn set_drain(runners: &Path, on: bool) -> io::Result<()> {
    let mark = drain_mark(runners);
    if !on {
        return remove_synced(&mark);
    }
    private_folder(runners)?;
    match fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&mark)
    {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    sync_folder(runners)
}

/// Whether the drain mark is set.
pub fn draining(runners: &Path) -> io::Result<bool> {
    drain_mark(runners).try_exists()
}

/// How many machine records each pool's folder holds, by pool name. A record this build cannot read counts too.
pub fn machines_left(runners: &Path) -> io::Result<BTreeMap<String, usize>> {
    let mut left = BTreeMap::new();
    let pools = match fs::read_dir(runners) {
        Ok(pools) => pools,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(left),
        Err(error) => return Err(error),
    };
    for pool in pools {
        let pool = pool?;
        let path = pool.path();
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => continue,
        }
        let count = machine_files(&path.join("machines"))?.len();
        left.insert(pool.file_name().to_string_lossy().into_owned(), count);
    }
    Ok(left)
}

/// The pool's folder on the host.
#[derive(Debug, Clone)]
pub struct Recorder {
    dir: PathBuf,
    keep: Duration,
    /// Held for each change of a machine's record, so that a record read to be written again is not one that was
    /// forgotten in between.
    machines: Arc<Mutex<()>>,
}

impl Recorder {
    /// The recorder of the pool whose folder is `dir`, keeping logs `days` days. The folder is made 0700.
    pub fn open(dir: PathBuf, days: u32) -> std::io::Result<Self> {
        private_folder(&dir)?;
        Ok(Self {
            dir,
            keep: Duration::from_secs(u64::from(days) * 86_400),
            machines: Arc::default(),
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
        let bytes = serde_json::to_vec(session).map_err(std::io::Error::other)?;
        write_whole(&self.session_file(session.scale_set_id), &bytes)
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

    fn machines_folder(&self) -> PathBuf {
        self.dir.join("machines")
    }

    fn machine_file(&self, name: &str) -> io::Result<PathBuf> {
        if !path_part(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a machine's name that cannot name a file",
            ));
        }
        Ok(self.machines_folder().join(format!("{name}.json")))
    }

    fn hold_machines(&self) -> MutexGuard<'_, ()> {
        // The lock guards no value, so a holder that panicked left nothing half made in it.
        self.machines.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a machine's record, in place of the one kept before. The file is whole or absent after a crash. The job's
    /// `acquire_job_url` is not kept.
    pub fn save_machine(&self, record: &MachineRecord) -> io::Result<()> {
        let path = self.machine_file(&record.name)?;
        let _held = self.hold_machines();
        write_machine(&path, record.clone())
    }

    /// Adds the job to a machine's record. `false` when there is no record: it never makes one. A file that cannot be
    /// read as the machine's record is an error, and is left as it is.
    pub fn note_job(&self, name: &str, job: &JobMessage) -> io::Result<bool> {
        let path = self.machine_file(name)?;
        let _held = self.hold_machines();
        let mut record = match read_machine(&path, name) {
            Ok(record) => record,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        record.job = Some(job.clone());
        write_machine(&path, record)?;
        Ok(true)
    }

    /// Forgets a machine's record, once the machine is over. One that is not there is fine.
    pub fn forget_machine(&self, name: &str) -> io::Result<()> {
        let path = self.machine_file(name)?;
        let _held = self.hold_machines();
        remove_synced(&path)
    }

    /// The machines on record. A file that holds no record this build can read is named in `unreadable` and left as it
    /// is; a folder that cannot be read is an error, for then the records are not known.
    pub fn machines(&self) -> io::Result<MachineRecords> {
        let mut found = MachineRecords::default();
        for (file, path) in machine_files(&self.machines_folder())? {
            let name = file.to_str().and_then(|file| file.strip_suffix(".json"));
            match name.map(|name| read_machine(&path, name)) {
                Some(Ok(record)) => found.machines.push(record),
                // Forgotten since the folder was listed.
                Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
                _ => found.unreadable.push(file.to_string_lossy().into_owned()),
            }
        }
        found.machines.sort_by(|a, b| a.name.cmp(&b.name));
        found.unreadable.sort();
        Ok(found)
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

    /// An empty place for one test's files.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("arca-runners-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).expect("meta").permissions().mode() & 0o777
    }

    fn machine(name: &str) -> MachineRecord {
        MachineRecord {
            v: MACHINE_RECORD_V,
            name: name.to_string(),
            scale_set: "acme-small".to_string(),
            cpu: 2,
            memory_mib: 4096,
            slot: 1,
            root: PathBuf::from("/srv/acme/machines").join(name),
            created_ms: 1_000,
            runner_start_ms: 2_000,
            runner_id: 31,
            mint_id: 32,
            job: None,
        }
    }

    fn job() -> JobMessage {
        JobMessage {
            job_id: "job-1".to_string(),
            job_display_name: "build".to_string(),
            acquire_job_url: "https://192.0.2.1/acquire?token=planted".to_string(),
            ..JobMessage::default()
        }
    }

    fn keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn a_machine_is_kept_whole_private_and_without_a_credential() {
        let dir = scratch("machine");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        let path = dir.join("machines/acme-1.json");
        let kept = || -> serde_json::Value {
            serde_json::from_slice(&fs::read(&path).expect("file")).expect("json")
        };
        let machine_keys = [
            "cpu",
            "createdMs",
            "memoryMib",
            "mintId",
            "name",
            "root",
            "runnerId",
            "runnerStartMs",
            "scaleSet",
            "slot",
            "v",
        ];
        recorder.save_machine(&machine("acme-1")).expect("save");
        assert_eq!(keys(&kept()), machine_keys);
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&dir.join("machines")), 0o700);

        let with_job = MachineRecord {
            job: Some(job()),
            ..machine("acme-1")
        };
        let kept_job = JobMessage {
            acquire_job_url: String::new(),
            ..job()
        };
        let mut with_job_keys = machine_keys.to_vec();
        with_job_keys.push("job");
        with_job_keys.sort_unstable();
        // Saved with a job, and a job noted on the record: neither keeps the job's address.
        for noted in [false, true] {
            if noted {
                recorder.save_machine(&machine("acme-1")).expect("save");
                assert!(recorder.note_job("acme-1", &job()).expect("note"));
            } else {
                recorder.save_machine(&with_job).expect("save");
            }
            let json = kept();
            assert_eq!(keys(&json), with_job_keys);
            assert_eq!(
                keys(&json["job"]),
                [
                    "acquireJobUrl",
                    "eventName",
                    "finishTime",
                    "jobDisplayName",
                    "jobId",
                    "jobWorkflowRef",
                    "messageType",
                    "ownerName",
                    "queueTime",
                    "repositoryName",
                    "requestLabels",
                    "result",
                    "runnerAssignTime",
                    "runnerId",
                    "runnerName",
                    "runnerRequestId",
                    "scaleSetAssignTime",
                    "workflowRunId",
                ]
            );
            assert_eq!(json["job"]["acquireJobUrl"], "");
            assert_eq!(
                recorder.machines().expect("read").machines,
                [MachineRecord {
                    job: Some(kept_job.clone()),
                    ..machine("acme-1")
                }]
            );
        }
        let files: Vec<_> = fs::read_dir(dir.join("machines"))
            .expect("folder")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(files, ["acme-1.json"], "no .part is left");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_job_is_added_only_to_a_machine_on_record() {
        let dir = scratch("note");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        assert!(!recorder.note_job("acme-1", &job()).expect("no folder yet"));
        recorder.save_machine(&machine("acme-1")).expect("save");
        assert!(recorder.note_job("acme-1", &job()).expect("note"));
        recorder.forget_machine("acme-1").expect("forget");
        assert!(!recorder.note_job("acme-1", &job()).expect("forgotten"));
        assert!(!dir.join("machines/acme-1.json").exists());
        recorder
            .forget_machine("acme-1")
            .expect("nothing to forget");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn noting_and_forgetting_at_once_never_leaves_a_record() {
        let dir = scratch("race");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        let path = dir.join("machines/acme-1.json");
        for round in 0..200 {
            recorder.save_machine(&machine("acme-1")).expect("save");
            let start = std::sync::Barrier::new(2);
            let (noting, forgetting) = (recorder.clone(), recorder.clone());
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    start.wait();
                    noting.note_job("acme-1", &job()).expect("note");
                });
                threads.spawn(|| {
                    start.wait();
                    forgetting.forget_machine("acme-1").expect("forget");
                });
            });
            assert!(!path.exists(), "round {round}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_record_costs_itself_only() {
        let dir = scratch("damaged");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        assert!(recorder.machines().expect("no folder").machines.is_empty());
        recorder.save_machine(&machine("good")).expect("save");
        let folder = dir.join("machines");
        let json = |record: &MachineRecord| serde_json::to_value(record).expect("json");
        // A field this build does not know is no damage.
        let mut later = json(&machine("good"));
        later["addedLater"] = serde_json::json!(true);
        fs::write(folder.join("good.json"), later.to_string()).expect("good");
        fs::write(folder.join("cut.json"), r#"{"v":1,"name":"cut""#).expect("cut");
        let other_version = MachineRecord {
            v: 2,
            ..machine("newer")
        };
        fs::write(folder.join("newer.json"), json(&other_version).to_string()).expect("newer");
        fs::write(
            folder.join("moved.json"),
            json(&machine("good")).to_string(),
        )
        .expect("moved");
        fs::write(folder.join("half.json.part"), "{").expect("part");

        let found = recorder.machines().expect("read");
        assert_eq!(found.machines, [machine("good")]);
        assert_eq!(found.unreadable, ["cut.json", "moved.json", "newer.json"]);
        for name in ["cut", "moved", "newer"] {
            let file = folder.join(format!("{name}.json"));
            let before = fs::read(&file).expect("still there");
            let error = recorder.note_job(name, &job()).expect_err("unreadable");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}");
            assert_eq!(fs::read(&file).expect("still there"), before, "{name}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_folder_that_cannot_be_read_is_an_error() {
        let runners = scratch("unreadable");
        let dir = runners.join("acme");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        fs::write(dir.join("machines"), "no folder").expect("plain file");
        assert!(recorder.machines().is_err());
        assert!(machines_left(&runners).is_err());
        assert!(recorder.save_machine(&machine("acme-1")).is_err());
        assert!(recorder.note_job("acme-1", &job()).is_err());
        let _ = fs::remove_dir_all(runners);
    }

    #[test]
    fn a_name_that_is_no_file_name_is_refused() {
        let dir = scratch("names");
        let recorder = Recorder::open(dir.clone(), 7).expect("open");
        for name in ["..", "a/b", ""] {
            let refused = [
                recorder.save_machine(&machine(name)).err(),
                recorder.note_job(name, &job()).err(),
                recorder.forget_machine(name).err(),
            ];
            for error in refused {
                let kind = error.expect("refused").kind();
                assert_eq!(kind, io::ErrorKind::InvalidInput, "{name:?}");
            }
        }
        assert_eq!(fs::read_dir(&dir).expect("folder").count(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_drain_mark_is_set_once_and_cleared_once() {
        let dir = scratch("drain");
        let runners = dir.join("runners");
        assert!(!draining(&runners).expect("no folder"));
        set_drain(&runners, false).expect("nothing to clear, no folder");
        for _ in 0..2 {
            set_drain(&runners, true).expect("on");
            assert!(draining(&runners).expect("read"));
        }
        assert_eq!(mode_of(&runners), 0o700);
        assert_eq!(mode_of(&runners.join("drain")), 0o600);
        for _ in 0..2 {
            set_drain(&runners, false).expect("off");
            assert!(!draining(&runners).expect("read"));
        }
        // A mark that cannot be looked for is not taken as absent.
        fs::remove_dir(&runners).expect("empty");
        fs::write(&runners, "no folder").expect("plain file");
        assert!(draining(&runners).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn machines_left_counts_each_pool() {
        let runners = scratch("left");
        assert_eq!(machines_left(&runners).expect("no folder"), BTreeMap::new());
        let pool = |name: &str| Recorder::open(runners.join(name), 7).expect("open");
        let busy = pool("acme-busy");
        busy.save_machine(&machine("acme-1")).expect("save");
        busy.save_machine(&machine("acme-2")).expect("save");
        fs::write(runners.join("acme-busy/machines/acme-3.json.part"), "{").expect("part");
        let emptied = pool("acme-emptied");
        emptied.save_machine(&machine("acme-1")).expect("save");
        emptied.forget_machine("acme-1").expect("forget");
        pool("acme-new");
        set_drain(&runners, true).expect("a file beside the pools");
        let count = |name: &str, left| (name.to_string(), left);
        assert_eq!(
            machines_left(&runners).expect("count"),
            BTreeMap::from([
                count("acme-busy", 2),
                count("acme-emptied", 0),
                count("acme-new", 0),
            ])
        );
        let _ = fs::remove_dir_all(runners);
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
