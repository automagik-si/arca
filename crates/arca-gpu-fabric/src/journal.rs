use crate::{
    Config, Result,
    config::{FileUse, private_file, separate_files},
};
use serde_json::Value;
use std::{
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
        let complete = line.last() == Some(&b'\n')
            && serde_json::from_slice::<Value>(&line).is_ok_and(|v| v.is_object());
        if !complete {
            damaged = true;
        } else if damaged {
            return Err(io::Error::other("interior journal corruption"));
        } else {
            valid_end += n as u64;
        }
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

impl Journal {
    pub fn open(cfg: &Config) -> Self {
        let path = cfg.receipts_path.clone();
        let credentials: Vec<_> = cfg.credential_paths().cloned().collect();
        Self::spawn(
            move || {
                let mut file =
                    private_file(&path, FileUse::JournalAppend)?.ok_or("missing journal")?;
                separate_files(&file, credentials.iter())?;
                rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                    .map_err(|_| "journal already in use")?;
                let end = valid_prefix(&mut file).map_err(|_| "cannot recover receipt journal")?;
                if file.metadata().map_err(|_| "cannot inspect journal")?.len() != end {
                    file.set_len(end)
                        .and_then(|()| file.sync_data())
                        .map_err(|_| "cannot repair journal")?;
                }
                Ok((file, end))
            },
            append,
        )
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
