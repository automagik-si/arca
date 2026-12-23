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
    io::{self, BufRead, BufReader, Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{Receiver, SyncSender, channel, sync_channel},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

// Receipts are far smaller. Never buffer an unbounded line from a damaged file.
const MAX_LINE: u64 = 64 * 1024;
// A write that takes longer than this has stalled.
const STALL_LIMIT: Duration = Duration::from_secs(10);
// How long a create waits for its own record.
const SYNC_LIMIT: Duration = Duration::from_secs(5);

// Retain the valid JSONL prefix. The newline commits a record, so only a tail without
// one is a torn write. Corruption in a committed record needs an operator.
fn scan_prefix(file: &mut File, mut visit: impl FnMut(Value) -> Result<()>) -> io::Result<u64> {
    let mut reader = BufReader::new(&*file);
    let mut line = Vec::new();
    let mut valid_end = 0;
    loop {
        line.clear();
        let n = (&mut reader)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)?;
        if n as u64 > MAX_LINE {
            return Err(io::Error::other("oversized journal line"));
        }
        if line.last() != Some(&b'\n') {
            break;
        }
        let value = serde_json::from_slice::<Value>(&line)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| io::Error::other("corrupt journal record"))?;
        visit(value).map_err(io::Error::other)?;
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
    // Set while the queue overflows. Any later synced write proves the writer recovered.
    stalled: AtomicBool,
    // Dropped receipts may have carried clocks or totals that no later receipt repeats.
    lost: AtomicBool,
    // Milliseconds since `opened`, or zero while no write is in flight.
    writing_since: AtomicU64,
}

pub(crate) struct Journal {
    sender: Option<SyncSender<Vec<u8>>>,
    counters: Arc<Counters>,
    finished: Receiver<()>,
    opened: Instant,
    queued: AtomicU64,
    synced: watch::Receiver<u64>,
}

fn millis(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

pub(crate) const RECENT_LIMIT: usize = 64;
const RECENT_TICKS: usize = 4;

/// The last lifecycle receipts, plus the latest spend tick per slot. Ticks have
/// their own limit so that periodic accounting never evicts a lifecycle event.
#[derive(Default)]
pub(crate) struct Recent(VecDeque<Value>);

impl Recent {
    pub fn push(&mut self, receipt: Value) {
        let tick = |r: &Value| r["event"] == "spend_tick";
        let ticking = tick(&receipt);
        let limit = if ticking {
            let same = |r: &Value| {
                tick(r)
                    && r["slot_id"] == receipt["slot_id"]
                    && r["provider"] == receipt["provider"]
            };
            self.0.retain(|r| !same(r));
            RECENT_TICKS
        } else {
            RECENT_LIMIT
        };
        if self.0.iter().filter(|r| tick(r) == ticking).count() >= limit
            && let Some(oldest) = self.0.iter().position(|r| tick(r) == ticking)
        {
            self.0.remove(oldest);
        }
        self.0.push_back(receipt);
    }
    pub fn receipts(&self) -> &VecDeque<Value> {
        &self.0
    }
}

pub(crate) struct HydratedState {
    pub recent: Recent,
    pub totals: Totals,
    pub meters: Vec<Meter>,
    pub now: Time,
}

impl HydratedState {
    fn empty(cfg: &Config) -> Self {
        Self {
            recent: Recent::default(),
            totals: Totals::default(),
            meters: std::iter::once(&cfg.tier1)
                .chain(cfg.fallback.iter())
                .map(|_| Meter::default())
                .collect(),
            now: chrono::Utc::now().with_nanosecond(0).unwrap_or_default(),
        }
    }

    fn read(&mut self, cfg: &Config, v: Value) -> Result<()> {
        self.totals.restore(&v, self.now)?;
        for (slot, meter) in std::iter::once(&cfg.tier1)
            .chain(cfg.fallback.iter())
            .zip(&mut self.meters)
        {
            let id = v.get("slot_id").unwrap_or(&v["instance_id"]);
            if id == &slot.instance_id && v["provider"] == slot.provider.name() {
                meter.restore(&v, self.now)?;
            }
        }
        self.recent.push(v);
        Ok(())
    }

    fn scan(&mut self, cfg: &Config, file: &mut File) -> Result<u64> {
        scan_prefix(file, |v| self.read(cfg, v)).map_err(|_| "cannot recover receipt journal")
    }
}

// Preflight the same recovery that startup performs, without repairing the file.
pub(crate) fn check(cfg: &Config, file: &mut File) -> Result<()> {
    HydratedState::empty(cfg).scan(cfg, file).map(drop)
}

impl Journal {
    pub fn open_and_hydrate(cfg: &Config) -> (Self, HydratedState) {
        Self::open_with(cfg, File::sync_data)
    }

    pub(super) fn open_with(
        cfg: &Config,
        sync: impl FnOnce(&File) -> io::Result<()>,
    ) -> (Self, HydratedState) {
        let mut state = HydratedState::empty(cfg);
        let opened = (|| {
            let mut file = private_file(&cfg.receipts_path, FileUse::JournalAppend)?
                .ok_or("missing journal")?;
            separate_files(&file, cfg.credential_paths())?;
            rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| "journal already in use")?;
            let end = state.scan(cfg, &mut file)?;
            if file.metadata().map_err(|_| "cannot inspect journal")?.len() != end {
                file.set_len(end).map_err(|_| "cannot repair journal")?;
            }
            // The last run may have stopped between a write and its sync. Nothing in the
            // journal authorizes an action before it is certainly on disk.
            sync(&file).map_err(|_| "cannot sync journal")?;
            Ok((file, end))
        })();
        let failed = opened.is_err();
        let journal = Self::spawn(move || opened, append);
        if failed {
            journal.counters.degraded.store(true, Relaxed);
            state = HydratedState::empty(cfg);
        }
        for meter in &mut state.meters {
            meter.lease_pending_create();
        }
        if !state.meters.iter().any(|meter| meter.lease.is_some()) {
            state.totals.run = Default::default();
        }
        (journal, state)
    }

    pub fn unavailable(&self) -> bool {
        let since = self.counters.writing_since.load(Relaxed);
        self.counters.degraded.load(Relaxed)
            || self.counters.stalled.load(Relaxed)
            || (since > 0
                && u128::from(millis(self.opened).saturating_sub(since)) >= STALL_LIMIT.as_millis())
    }

    /// Report once, after recovery, that receipts were dropped.
    pub fn recovered_from_loss(&self) -> bool {
        !self.unavailable() && self.counters.lost.swap(false, Relaxed)
    }

    #[cfg(test)]
    pub(super) fn writer(file: File, end: u64) -> Self {
        Self::spawn(move || Ok((file, end)), append)
    }

    #[cfg(test)]
    pub(super) fn with_write(
        file: File,
        end: u64,
        write: impl FnMut(&mut File, &[u8]) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::spawn(move || Ok((file, end)), write)
    }

    fn spawn(
        open: impl FnOnce() -> Result<(File, u64)> + Send + 'static,
        mut write: impl FnMut(&mut File, &[u8]) -> io::Result<()> + Send + 'static,
    ) -> Self {
        let (sender, receiver) = sync_channel::<Vec<u8>>(64);
        let (done, finished) = channel();
        let (progress, synced) = watch::channel(0_u64);
        let counters = Arc::new(Counters::default());
        let worker = counters.clone();
        let opened = Instant::now();
        let thread = std::thread::Builder::new()
            .name("fabric-receipts".into())
            .spawn(move || {
                let (mut file, mut end) = match open() {
                    Ok(opened) => opened,
                    Err(reason) => {
                        eprintln!("GPU fabric receipt journal degraded: {reason}");
                        worker.degraded.store(true, Relaxed);
                        worker.errors.fetch_add(1, Relaxed);
                        drop(progress);
                        // Count records queued during startup as dropped too.
                        for _ in receiver {
                            worker.dropped.fetch_add(1, Relaxed);
                        }
                        return;
                    }
                };
                worker.ready.store(true, Relaxed);
                for line in receiver {
                    loop {
                        worker.writing_since.store(millis(opened), Relaxed);
                        // The cleanup after a failed write can fail too, so repeat it here.
                        let result = (|| {
                            if file.metadata()?.len() != end {
                                file.set_len(end)?;
                            }
                            write(&mut file, &line)
                        })();
                        if result.is_ok() {
                            worker.degraded.store(false, Relaxed);
                            worker.stalled.store(false, Relaxed);
                            worker.writing_since.store(0, Relaxed);
                            end += line.len() as u64;
                            progress.send_modify(|n| *n += 1);
                            break;
                        }
                        // A restart would trust a complete line, so leave none that never synced.
                        let _ = file.set_len(end);
                        worker.errors.fetch_add(1, Relaxed);
                        worker.degraded.store(true, Relaxed);
                        worker.writing_since.store(0, Relaxed);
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
            opened,
            queued: AtomicU64::new(0),
            synced,
        }
    }

    /// Queue a receipt. Returns its place in the queue, or None when it was dropped.
    pub fn enqueue(&self, receipt: &Value) -> Option<u64> {
        let line = format!("{receipt}\n").into_bytes();
        let sender = self.sender.as_ref().expect("journal open");
        // A longer line would make the whole journal unreadable at the next start.
        if line.len() as u64 > MAX_LINE || sender.try_send(line).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
            self.counters.lost.store(true, Relaxed);
            self.counters.stalled.store(true, Relaxed);
            return None;
        }
        Some(self.queued.fetch_add(1, Relaxed) + 1)
    }

    /// Wait until the receipt at this place is on disk.
    pub fn synced(&self, place: Option<u64>) -> impl Future<Output = bool> + use<> {
        let mut synced = self.synced.clone();
        async move {
            let Some(place) = place else { return false };
            let written = synced.wait_for(|n| *n >= place);
            matches!(tokio::time::timeout(SYNC_LIMIT, written).await, Ok(Ok(_)))
        }
    }

    /// Whether the receipt at this place is on disk by now.
    pub fn reached(&self, place: Option<u64>) -> bool {
        place.is_some_and(|place| *self.synced.borrow() >= place)
    }

    pub fn status(&self) -> Value {
        let state = if self.unavailable() {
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
    fn unfinished_write_blocks_until_it_syncs() {
        let path = std::env::temp_dir().join(format!("fabric-writer-slow-{}", std::process::id()));
        let file = File::options()
            .append(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let (entered, waiting) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let mut writer = Journal::with_write(file, 0, move |file, line| {
            entered.send(()).unwrap();
            hold.recv().unwrap();
            append(file, line)
        });
        writer.enqueue(&json!({"n":0}));
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!writer.unavailable());
        // Age the write without waiting for it.
        writer.opened -= STALL_LIMIT * 2;
        assert!(writer.unavailable());
        assert_eq!(writer.status()["state"], "degraded");
        assert_eq!(writer.status()["dropped_receipts"], 0);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while writer.unavailable() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!writer.recovered_from_loss());
        drop(writer);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn oversized_lines_fail_without_buffering_the_rest() {
        let path = std::env::temp_dir().join(format!("fabric-long-line-{}", std::process::id()));
        let long = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_LINE as usize));
        for (contents, valid) in [
            (format!("{{}}\n{long}\n{{}}\n"), false),
            (format!("{{}}\n{long}"), false),
            (format!("{{}}\n{}", &long[..1024]), true),
        ] {
            fs::write(&path, contents).unwrap();
            let mut seen = 0;
            let end = scan_prefix(&mut File::open(&path).unwrap(), |_| {
                seen += 1;
                Ok(())
            });
            assert_eq!(end.ok(), valid.then_some(3));
            assert_eq!(seen, 1);
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_line_that_no_start_could_read_is_never_written() {
        let path = std::env::temp_dir().join(format!("fabric-line-limit-{}", std::process::id()));
        let mut options = File::options();
        let file = options.append(true).create_new(true).open(&path).unwrap();
        let writer = Journal::writer(file, 0);
        // Everything around the padding, with the newline, takes eleven bytes.
        let of = |bytes: u64| json!({"pad":"x".repeat(bytes as usize - 11)});
        assert_eq!(writer.enqueue(&of(MAX_LINE)), Some(1));
        assert_eq!(writer.enqueue(&of(MAX_LINE + 1)), None);
        assert!(!writer.reached(None));
        assert_eq!(writer.status()["dropped_receipts"], 1);
        drop(writer);
        let mut seen = 0;
        let end = scan_prefix(&mut File::open(&path).unwrap(), |_| {
            seen += 1;
            Ok(())
        });
        assert_eq!((end.ok(), seen), (Some(MAX_LINE), 1));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recent_ticks_never_evict_lifecycle_receipts() {
        let mut recent = Recent::default();
        for n in 0..RECENT_LIMIT {
            recent.push(json!({"event":"lease_started","n":n}));
        }
        for n in 0..500 {
            recent.push(json!({"event":"spend_tick","slot_id":format!("slot-{}", n % 2),"n":n}));
        }
        let count = |recent: &Recent, event: &str| {
            let of_event = |r: &&Value| r["event"] == event;
            recent.receipts().iter().filter(of_event).count()
        };
        assert_eq!(count(&recent, "lease_started"), RECENT_LIMIT);
        assert_eq!(count(&recent, "spend_tick"), 2);
        assert_eq!(recent.receipts().back().unwrap()["n"], 499);
        recent.push(json!({"event":"rental_stopped"}));
        assert_eq!(recent.receipts()[0]["n"], 1);
        assert_eq!(count(&recent, "spend_tick"), 2);
        for n in 0..10 {
            recent.push(json!({"event":"spend_tick","slot_id":n}));
        }
        assert_eq!(count(&recent, "spend_tick"), RECENT_TICKS);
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
        writer.enqueue(&json!({"n":0}));
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        for n in 1..=65 {
            writer.enqueue(&json!({"n":n}));
        }
        assert_eq!(writer.status()["dropped_receipts"], 1);
        assert!(writer.unavailable());
        assert!(!writer.recovered_from_loss());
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
        // The count survives recovery, but it no longer blocks paid wakes.
        assert_eq!(writer.status()["dropped_receipts"], 1);
        assert!(!writer.unavailable());
        assert!(writer.recovered_from_loss());
        assert!(!writer.recovered_from_loss());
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
