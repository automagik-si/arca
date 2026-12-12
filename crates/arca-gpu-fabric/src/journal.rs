use crate::{
    Result,
    config::{FileUse, private_file},
};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::{SyncSender, sync_channel},
    },
    time::Duration,
};

// Retain the valid JSONL prefix. A torn write can also leave a complete JSON value
// without the newline that commits the record.
fn recover(file: &mut File) -> io::Result<u64> {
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
    if damaged {
        file.set_len(valid_end)?;
        file.sync_data()?;
    }
    Ok(valid_end)
}

#[derive(Default)]
struct Counters {
    errors: AtomicU64,
    dropped: AtomicU64,
    closed: AtomicBool,
}

pub(crate) struct Journal {
    sender: Option<SyncSender<Value>>,
    thread: Option<std::thread::JoinHandle<()>>,
    counters: Arc<Counters>,
}

impl Journal {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = private_file(path, FileUse::JournalAppend)?.ok_or("missing journal")?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "journal already in use")?;
        let end = recover(&mut file).map_err(|_| "cannot recover receipt journal")?;
        Self::writer(file, end)
    }

    pub(super) fn writer(mut file: File, mut end: u64) -> Result<Self> {
        let (sender, receiver) = sync_channel::<Value>(64);
        let counters = Arc::new(Counters::default());
        let worker = counters.clone();
        let thread = std::thread::Builder::new()
            .name("fabric-receipts".into())
            .spawn(move || {
                for receipt in receiver {
                    let mut line = receipt.to_string().into_bytes();
                    line.push(b'\n');
                    loop {
                        // Restore the last synced boundary before retrying a partial write or failed sync.
                        let result = (|| {
                            if file.metadata()?.len() != end {
                                file.set_len(end)?;
                            }
                            file.write_all(&line)?;
                            file.sync_data()
                        })();
                        if result.is_ok() {
                            end += line.len() as u64;
                            break;
                        }
                        worker.errors.fetch_add(1, Relaxed);
                        if worker.closed.load(Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            })
            .map_err(|_| "cannot start journal writer")?;
        Ok(Self {
            sender: Some(sender),
            thread: Some(thread),
            counters,
        })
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
        serde_json::json!({"write_errors":self.counters.errors.load(Relaxed),"dropped_receipts":self.counters.dropped.load(Relaxed)})
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.counters.closed.store(true, Relaxed);
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
