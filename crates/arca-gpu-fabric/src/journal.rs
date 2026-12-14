use crate::{
    Config, Result,
    budget::{Meter, Time, Totals},
    config::{FileUse, private_file, separate_files},
};
use chrono::Timelike;
use serde_json::Value;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, BufRead, BufReader, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{Receiver, SyncSender, channel, sync_channel},
    },
    time::Duration,
};

// Retain the valid JSONL prefix. A torn write can also leave a complete JSON value
// without the newline that commits the record.
pub(crate) fn valid_prefix(file: &mut File) -> io::Result<u64> {
    scan_prefix(file, |_| {})
}

fn scan_prefix(file: &mut File, mut visit: impl FnMut(Value)) -> io::Result<u64> {
    let mut reader = BufReader::new(&*file);
    let mut line = Vec::new();
    let mut valid_end = 0;
    let mut damaged = false;
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        let value = serde_json::from_slice::<Value>(&line)
            .ok()
            .filter(Value::is_object);
        let Some(value) = value.filter(|_| line.last() == Some(&b'\n')) else {
            damaged = true;
            continue;
        };
        if damaged {
            return Err(io::Error::other("interior journal corruption"));
        }
        visit(value);
        valid_end += n as u64;
    }
    Ok(valid_end)
}

#[derive(Default)]
struct Counters {
    errors: AtomicU64,
    dropped: AtomicU64,
    closed: AtomicBool,
    ready: AtomicBool,
    degraded: AtomicBool,
}

pub(crate) struct Journal {
    sender: Option<SyncSender<Value>>,
    counters: Arc<Counters>,
    finished: Receiver<()>,
}

pub(crate) const RECENT_LIMIT: usize = 64;

pub(crate) struct HydratedState {
    pub recent: VecDeque<Value>,
    pub totals: Totals,
    pub meters: Vec<Meter>,
    pub now: Time,
}

impl HydratedState {
    fn empty(cfg: &Config) -> Self {
        Self {
            recent: VecDeque::new(),
            totals: Totals::default(),
            meters: std::iter::once(&cfg.tier1)
                .chain(cfg.fallback.iter())
                .map(|_| Meter::default())
                .collect(),
            now: chrono::Utc::now().with_nanosecond(0).unwrap_or_default(),
        }
    }

    fn read(&mut self, cfg: &Config, v: Value) {
        self.totals.restore(&v, self.now);
        for (slot, meter) in std::iter::once(&cfg.tier1)
            .chain(cfg.fallback.iter())
            .zip(&mut self.meters)
        {
            let id = v.get("slot_id").unwrap_or(&v["instance_id"]);
            if id == &slot.instance_id && v["provider"] == slot.provider.name() {
                meter.restore(&v);
            }
        }
        if self.recent.len() == RECENT_LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(v);
    }
}

impl Journal {
    pub fn open_and_hydrate(cfg: &Config) -> (Self, HydratedState) {
        let mut state = HydratedState::empty(cfg);
        let opened = (|| {
            let mut file = private_file(&cfg.receipts_path, FileUse::JournalAppend)?
                .ok_or("missing journal")?;
            separate_files(&file, cfg.credential_paths())?;
            rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| "journal already in use")?;
            let end = scan_prefix(&mut file, |v| state.read(cfg, v))
                .map_err(|_| "cannot recover receipt journal")?;
            if file.metadata().map_err(|_| "cannot inspect journal")?.len() != end {
                file.set_len(end)
                    .and_then(|()| file.sync_data())
                    .map_err(|_| "cannot repair journal")?;
            }
            Ok((file, end))
        })();
        let failed = opened.is_err();
        let journal = Self::spawn(move || opened, append);
        if failed {
            journal.counters.degraded.store(true, Relaxed);
            state = HydratedState::empty(cfg);
        }
        if !state.meters.iter().any(|meter| meter.lease.is_some()) {
            state.totals.run = Default::default();
        }
        (journal, state)
    }

    pub fn unavailable(&self) -> bool {
        self.counters.degraded.load(Relaxed) || self.counters.dropped.load(Relaxed) > 0
    }

    #[cfg(test)]
    pub(super) fn writer(file: File, end: u64) -> Self {
        Self::spawn(move || Ok((file, end)), append)
    }

    fn spawn(
        open: impl FnOnce() -> Result<(File, u64)> + Send + 'static,
        mut write: impl FnMut(&mut File, &[u8]) -> io::Result<()> + Send + 'static,
    ) -> Self {
        let (sender, receiver) = sync_channel::<Value>(64);
        let (done, finished) = channel();
        let counters = Arc::new(Counters::default());
        let worker = counters.clone();
        let thread = std::thread::Builder::new()
            .name("fabric-receipts".into())
            .spawn(move || {
                let (mut file, mut end) = match open() {
                    Ok(opened) => opened,
                    Err(reason) => {
                        eprintln!("GPU fabric receipt journal degraded: {reason}");
                        worker.degraded.store(true, Relaxed);
                        worker.errors.fetch_add(1, Relaxed);
                        // Count records queued during startup as dropped too.
                        for _ in receiver {
                            worker.dropped.fetch_add(1, Relaxed);
                        }
                        return;
                    }
                };
                worker.ready.store(true, Relaxed);
                for receipt in receiver {
                    let mut line = receipt.to_string().into_bytes();
                    line.push(b'\n');
                    loop {
                        // Restore the last synced boundary before retrying a partial write or failed sync.
                        let result = (|| {
                            if file.metadata()?.len() != end {
                                file.set_len(end)?;
                            }
                            write(&mut file, &line)
                        })();
                        if result.is_ok() {
                            worker.degraded.store(false, Relaxed);
                            end += line.len() as u64;
                            break;
                        }
                        worker.errors.fetch_add(1, Relaxed);
                        worker.degraded.store(true, Relaxed);
                        if worker.closed.load(Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
                drop(file);
                let _ = done.send(());
            })
            .ok();
        if thread.is_none() {
            counters.degraded.store(true, Relaxed);
            counters.errors.fetch_add(1, Relaxed);
            eprintln!("GPU fabric receipt journal writer unavailable");
        }
        Self {
            sender: Some(sender),
            counters,
            finished,
        }
    }

    pub fn enqueue(&self, receipt: Value) {
        if self
            .sender
            .as_ref()
            .expect("journal open")
            .try_send(receipt)
            .is_err()
        {
            self.counters.dropped.fetch_add(1, Relaxed);
        }
    }

    pub fn status(&self) -> Value {
        let state = if self.counters.degraded.load(Relaxed) {
            "degraded"
        } else if self.counters.ready.load(Relaxed) {
            "ready"
        } else {
            "opening"
        };
        serde_json::json!({"state":state,"write_errors":self.counters.errors.load(Relaxed),"dropped_receipts":self.counters.dropped.load(Relaxed)})
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.counters.closed.store(true, Relaxed);
        self.sender.take();
        // The OS may stall even while closing the descriptor. Let the detached
        // writer finish on its own after the shutdown grace period.
        let _ = self.finished.recv_timeout(Duration::from_millis(150));
    }
}

fn append(file: &mut File, line: &[u8]) -> io::Result<()> {
    file.write_all(line)?;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{fs, sync::mpsc, time::Instant};

    #[test]
    fn stalled_open_has_bounded_shutdown() {
        let (release, hold) = mpsc::channel();
        let writer = Journal::spawn(
            move || {
                let _ = hold.recv();
                Err("fixture released")
            },
            append,
        );
        let (done, finished) = mpsc::channel();
        std::thread::spawn(move || {
            drop(writer);
            let _ = done.send(());
        });
        let bounded = finished.recv_timeout(Duration::from_secs(2)).is_ok();
        release.send(()).unwrap();
        assert!(bounded);
    }

    #[test]
    fn partial_append_failed_sync_and_queue_overflow_preserve_the_synced_prefix() {
        let path =
            std::env::temp_dir().join(format!("fabric-writer-faults-{}", std::process::id()));
        let file = File::options()
            .append(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let (entered, waiting) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let mut attempt = 0;
        let writer = Journal::spawn(
            move || Ok((file, 0)),
            move |file, line| {
                attempt += 1;
                match attempt {
                    1 => {
                        file.write_all(&line[..2])?;
                        entered.send(()).unwrap();
                        hold.recv().unwrap();
                        Err(io::Error::other("injected partial append"))
                    }
                    2 => {
                        file.write_all(line)?;
                        Err(io::Error::other("injected sync failure"))
                    }
                    _ => append(file, line),
                }
            },
        );
        writer.enqueue(json!({"n":0}));
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        for n in 1..=65 {
            writer.enqueue(json!({"n":n}));
        }
        assert_eq!(writer.status()["dropped_receipts"], 1);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while fs::read(&path)
            .unwrap()
            .iter()
            .filter(|b| **b == b'\n')
            .count()
            != 65
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(writer.status()["write_errors"], 2);
        assert_eq!(writer.status()["state"], "ready");
        drop(writer);
        let actual: Vec<Value> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(actual, (0..65).map(|n| json!({"n":n})).collect::<Vec<_>>());
        fs::remove_file(path).unwrap();
    }
}
