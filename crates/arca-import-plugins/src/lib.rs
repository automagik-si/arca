//! Reference adapters. Each binary selects one source implementation and speaks the
//! same stdio protocol as an independently installed third-party executable.
mod block;
mod ssh;
use arca_import::{
    self as wire, Artifact, Check, Chunk, Dependency, Evidence, ImportPlan, Inventory, Kind,
    Receipt, Resource, Warning, invalid,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    os::unix::process::parent_id,
    path::{Path, PathBuf},
    process::{ChildStderr, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// How often a long step tells the host that it moves. Shorter steps say nothing.
const BEAT: Duration = Duration::from_secs(30);
/// The line that a command writes to stderr when it reads data on the source and sends nothing yet.
const READS: &str = "arca-source-reads";

pub use block::Block;
pub use ssh::Ssh;

pub trait Runner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>>;
    /// Run a command that shares `lock`, so that it stays locked until the last process of the
    /// command is gone, even when this one is killed first.
    fn run_locked(&self, _lock: &File, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        self.run(program, args)
    }
}
/// The exit code of a source command that failed.
#[derive(Debug)]
pub struct Exit(pub i32);
impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "source command failed with exit code {}", self.0)
    }
}
impl std::error::Error for Exit {}

/// Runs short commands.
pub struct System;
impl Runner for System {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        supervise(program, args, Stdio::null(), |_, _| Ok(()))
    }
}
/// Runs commands that may take hours. It calls `beat` at most once per `every`, and only when the
/// command has read or written data since, here or on the source, so a command that hangs stays
/// silent. It stops the command when the host that started this plugin is gone.
pub struct Active<F> {
    every: Duration,
    beat: F,
    host: u32,
}
impl<F: Fn()> Active<F> {
    pub fn new(every: Duration, beat: F) -> Self {
        Self {
            every,
            beat,
            host: parent_id(),
        }
    }
    fn supervise(&self, program: &str, args: &[String], input: Stdio) -> io::Result<Vec<u8>> {
        let (mut checked, mut seen) = (Instant::now(), (0, 0));
        supervise(program, args, input, |pid, reads| {
            if parent_id() != self.host {
                // The host gives a plugin a process group of its own. End all of it: rsync's
                // receiver would otherwise wait for the network and keep the files locked.
                use rustix::process::{Signal, getpgrp, getpid, kill_current_process_group};
                if getpgrp() == getpid() {
                    let _ = kill_current_process_group(Signal::KILL);
                }
                return Err(invalid("the import host is gone"));
            }
            if checked.elapsed() >= self.every {
                checked = Instant::now();
                let now = (io_bytes(pid), reads);
                if now != seen {
                    seen = now;
                    (self.beat)();
                }
            }
            Ok(())
        })
    }
}
impl<F: Fn()> Runner for Active<F> {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        self.supervise(program, args, Stdio::null())
    }
    fn run_locked(&self, lock: &File, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        // No command here reads its input. It carries the lock to every child process.
        self.supervise(program, args, lock.try_clone()?.into())
    }
}
/// Bytes that a process and its children have read and written so far. ssh and what it starts do
/// not count: keepalive traffic says that the connection lives, not that the copy moves.
fn io_bytes(pid: u32) -> u64 {
    let read = |file: &str| fs::read_to_string(format!("/proc/{pid}/{file}")).unwrap_or_default();
    if read("comm").trim_end() == "ssh" {
        return 0;
    }
    let own = read("io")
        .lines()
        .filter_map(|line| {
            line.strip_prefix("rchar: ")
                .or(line.strip_prefix("wchar: "))
        })
        .filter_map(|n| n.parse::<u64>().ok())
        .sum();
    let children = fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|task| fs::read_to_string(task.path().join("children")).ok())
        .flat_map(|pids| {
            pids.split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .collect::<Vec<u32>>()
        });
    children.map(io_bytes).fold(own, u64::wrapping_add)
}
/// Count the lines that report reading on the source. Nothing else of stderr is used.
fn count_reads(stderr: ChildStderr, reads: &AtomicU64) {
    let mut stderr = io::BufReader::new(stderr);
    let mut line = vec![];
    while (&mut stderr)
        .take(4096)
        .read_until(b'\n', &mut line)
        .is_ok_and(|n| n > 0)
    {
        if line.strip_suffix(b"\n") == Some(READS.as_bytes()) {
            reads.fetch_add(1, Ordering::Relaxed);
        }
        line.clear();
    }
}
/// Run a command and call `idle` with its process ID and the reports of reading on the source.
fn supervise(
    program: &str,
    args: &[String],
    input: Stdio,
    mut idle: impl FnMut(u32, u64) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(input)
        .spawn()?;
    let reads = Arc::new(AtomicU64::new(0));
    let (stderr, counter) = (child.stderr.take().unwrap(), reads.clone());
    // Not joined: a process that outlives the command may hold stderr.
    std::thread::spawn(move || count_reads(stderr, &counter));
    let output = child.stdout.take().unwrap();
    // Past the bound the pipe closes, which ends the command.
    let reader = std::thread::spawn(move || {
        let mut bytes = vec![];
        output
            .take(wire::FRAME as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let mut pause = Duration::from_millis(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if let Err(e) = idle(child.id(), reads.load(Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(200));
    };
    let output = reader
        .join()
        .map_err(|_| invalid("source command output lost"))??;
    if output.len() > wire::FRAME {
        return Err(invalid("source command exceeded output bound"));
    }
    match status.code() {
        Some(0) => Ok(output),
        Some(code) => Err(io::Error::other(Exit(code))),
        None => Err(invalid("source command was killed")),
    }
}
/// Passes on what it reads and beats while it does.
struct Beating<R, F> {
    inner: R,
    beat: F,
    last: Instant,
}
impl<R: Read, F: Fn()> Read for Beating<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.last.elapsed() >= BEAT {
            self.last = Instant::now();
            (self.beat)();
        }
        self.inner.read(buf)
    }
}
pub trait Adapter {
    fn inspect(&self, runner: &dyn Runner) -> io::Result<Inventory>;
    fn name(&self) -> &str;
    /// Return a read-only local artifact. Any plugin-owned files live under work. A finished
    /// artifact in work is from this apply or one that the operator resumed: the host removes it
    /// before a new copy.
    fn materialize(&self, runner: &dyn Runner, work: &Path, rehearsal: bool)
    -> io::Result<PathBuf>;
}
fn inventory(bytes: u64, fingerprint: String, cpu: u32, ram: u64) -> Inventory {
    Inventory {
        source_fingerprint: fingerprint,
        os: "linux".into(),
        arch: "x86_64".into(),
        vcpu: cpu,
        mem_mib: ram,
        disks: vec![Artifact {
            id: "root-disk".into(),
            kind: Kind::Ext4,
            expected_bytes: bytes,
            expected_sha256: None,
        }],
        mounts: vec![],
        units: vec![],
        services: vec![],
        capabilities: wire::METHODS.map(str::to_owned).to_vec(),
        dependencies: vec![],
        warnings: vec![],
    }
}
fn plan(i: &Inventory, name: &str) -> io::Result<ImportPlan> {
    if i.disks.len() != 1 || i.arch != "x86_64" {
        return Err(invalid("unsupported source inventory"));
    }
    let resource = Resource::Vm {
        name: name.into(),
        vcpu: i.vcpu,
        mem_mib: i.mem_mib,
        disk_artifact: i.disks[0].id.clone(),
    };
    let p = ImportPlan {
        source_fingerprint: i.source_fingerprint.clone(),
        artifacts: i.disks.clone(),
        resources: vec![resource],
        dependencies: vec![Dependency {
            resource: name.into(),
            requires: i.disks[0].id.clone(),
        }],
        secret_refs: vec![],
        checks: vec![Check {
            code: "runtime-validate".into(),
        }],
        warnings: i.warnings.clone(),
    };
    p.vm()?;
    Ok(p)
}
struct State<A> {
    adapter: A,
    inventory: Inventory,
    digest: Option<String>,
    source: Option<File>,
    final_hash: Option<String>,
    rehearsal: bool,
}
impl<A: Adapter> State<A> {
    fn extract(&mut self, params: &Value) -> io::Result<Chunk> {
        let digest = self
            .digest
            .as_deref()
            .ok_or_else(|| invalid("plan required"))?;
        let disk = &self.inventory.disks[0];
        if params["planDigest"] != digest || params["artifactId"] != disk.id {
            return Err(invalid("unplanned artifact"));
        }
        let offset = params["cursor"]
            .as_u64()
            .filter(|n| *n <= disk.expected_bytes)
            .ok_or_else(|| invalid("invalid cursor"))?;
        if self.source.is_none() {
            let work = Path::new("snapshot");
            wire::staging::private_dir(work)?;
            let runner = Active::new(BEAT, progress);
            let path = self.adapter.materialize(&runner, work, self.rehearsal)?;
            let file = File::open(path)?;
            if file.metadata()?.len() != disk.expected_bytes {
                return Err(invalid("source capacity changed"));
            }
            self.source = Some(file);
        }
        let file = self.source.as_mut().unwrap();
        file.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0; (disk.expected_bytes - offset).min(wire::CHUNK as u64) as usize];
        file.read_exact(&mut data)?;
        let next = offset + data.len() as u64;
        if next == disk.expected_bytes {
            file.rewind()?;
            self.final_hash = Some(wire::hash_reader(Beating {
                inner: file,
                beat: progress,
                last: Instant::now(),
            })?);
        } else {
            self.final_hash = None;
        }
        Ok(Chunk {
            cursor: offset,
            next_cursor: next,
            data: STANDARD.encode(&data),
            sha256: wire::sha(&data),
            final_sha256: self.final_hash.clone(),
        })
    }
    fn verified(&self, params: &Value) -> io::Result<bool> {
        let r: Receipt = serde_json::from_value(params["receipt"].clone())?;
        Ok(self.digest.as_deref() == Some(&r.plan_digest)
            && r.artifact_id == self.inventory.disks[0].id
            && r.bytes == self.inventory.disks[0].expected_bytes
            && self.final_hash.as_deref() == Some(&r.sha256)
            && self.adapter.inspect(&System)?.source_fingerprint
                == self.inventory.source_fingerprint)
    }
}
/// Remove everything but the directory that the next copy compares with the source.
fn discard_finished(work: &Path) -> io::Result<()> {
    let kept = Path::new(wire::KEPT).file_name();
    let mut empty = true;
    let entries = match fs::read_dir(work) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            fs::remove_file(entry.path())?;
        } else if Some(entry.file_name().as_os_str()) == kept {
            empty = false;
        } else {
            fs::remove_dir_all(entry.path())?;
        }
    }
    if empty {
        fs::remove_dir(work)?;
    }
    Ok(())
}
fn send(message: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    if bytes.len() + 1 > wire::FRAME {
        return Err(invalid("response exceeds frame bound"));
    }
    let mut output = io::stdout().lock();
    output.write_all(&bytes)?;
    output.write_all(b"\n")?;
    output.flush()
}
/// A host that is gone is noticed elsewhere.
fn progress() {
    let _ = send(&json!({"jsonrpc":"2.0","method":"progress"}));
}
fn dispatch<A: Adapter + serde::de::DeserializeOwned>(
    state: &mut Option<State<A>>,
    method: &str,
    params: &Value,
) -> io::Result<Value> {
    if method == "inspect" {
        let path = params["sourceRef"]
            .as_str()
            .ok_or_else(|| invalid("missing source descriptor"))?;
        let mut text = vec![];
        File::open(path)?.take(65537).read_to_end(&mut text)?;
        if text.len() > 65536 {
            return Err(invalid("descriptor too large"));
        }
        let adapter: A = serde_json::from_slice(&text)?;
        let inventory = adapter.inspect(&System)?;
        let result = serde_json::to_value(&inventory)?;
        *state = Some(State {
            adapter,
            inventory,
            digest: None,
            source: None,
            final_hash: None,
            rehearsal: false,
        });
        return Ok(result);
    }
    let s = state.as_mut().ok_or_else(|| invalid("inspect required"))?;
    match method {
        "plan" => {
            if params["inventory"] != serde_json::to_value(&s.inventory)? {
                return Err(invalid("inventory changed"));
            }
            let options: wire::Options = serde_json::from_value(params["options"].clone())?;
            s.rehearsal = options.rehearsal;
            let p = plan(&s.inventory, s.adapter.name())?;
            s.digest = Some(p.digest()?);
            Ok(serde_json::to_value(p)?)
        }
        "extract" => Ok(serde_json::to_value(s.extract(params)?)?),
        "verify" => Ok(serde_json::to_value(Evidence {
            ok: s.verified(params)?,
            warnings: if Path::new("snapshot").join(wire::VANISHED).exists() {
                vec![Warning {
                    code: wire::VANISHED.into(),
                }]
            } else {
                vec![]
            },
        })?),
        "rollback" => {
            let r: Receipt = serde_json::from_value(params["receipt"].clone())?;
            if s.digest.as_deref() != Some(&r.plan_digest)
                || r.artifact_id != s.inventory.disks[0].id
            {
                return Err(invalid("unknown receipt"));
            }
            s.source = None;
            discard_finished(Path::new("snapshot"))?;
            Ok(json!({"ok":true}))
        }
        _ => Err(invalid("unknown method")),
    }
}
pub fn serve<A: Adapter + serde::de::DeserializeOwned>(name: &str) -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--manifest") {
        let digest = wire::hash_reader(File::open(std::env::current_exe()?)?)?;
        println!(
            "{}",
            json!({"name":name,"executable":name,"protocol":wire::PROTOCOL,"sha256":digest,"capabilities":wire::METHODS})
        );
        return Ok(());
    }
    let mut input = io::stdin().lock();
    let mut state = None;
    loop {
        let mut line = vec![];
        if (&mut input)
            .take(wire::FRAME as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        if line.len() > wire::FRAME || line.last() != Some(&b'\n') {
            return Err(invalid("invalid request frame"));
        }
        let request: Value = serde_json::from_slice(&line)?;
        let id = &request["id"];
        let result = if request["jsonrpc"] == "2.0" && id.is_u64() {
            dispatch::<A>(
                &mut state,
                request["method"].as_str().unwrap_or(""),
                &request["params"],
            )
        } else {
            Err(invalid("invalid request"))
        };
        // No command output, source descriptor, or arbitrary error string crosses the wire.
        // A refusal says what the operator has to change on the source.
        let reply = match result {
            Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
            Err(e) => {
                let mut error = json!({"code":-32000,"message":"source operation failed"});
                if let Some(refusal) = e.get_ref().and_then(|e| e.downcast_ref::<wire::Refusal>()) {
                    error["data"] = serde_json::to_value(refusal)?;
                }
                json!({"jsonrpc":"2.0","id":id,"error":error})
            }
        };
        send(&reply)?;
    }
}
