//! Newline-delimited JSON-RPC 2.0, one in-flight request per session.
use crate::{discovery::Verified, invalid, strict::Unique};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{io, os::fd::AsRawFd, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

/// Compatible callers validate methods at discovery and handle refusals themselves.
/// Strict sessions additionally restrict dispatch and close on protocol faults.
pub enum Policy {
    Compatible,
    Strict { methods: Vec<String> },
}

pub enum Reply<T> {
    Result(T),
    /// The message is discarded. The protocol can decode its own error data.
    Error {
        code: i64,
        data: Option<Value>,
    },
}

struct Process {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Some(pid) = self
            .child
            .id()
            .and_then(|p| rustix::process::Pid::from_raw(p as i32))
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

pub struct Session {
    process: Option<Process>,
    id: u64,
    frame: usize,
    policy: Policy,
}

impl Session {
    /// The frame budget counts the final LF in both directions.
    pub fn start<P>(
        plugin: &Verified<P>,
        work: &Path,
        frame: usize,
        policy: Policy,
    ) -> io::Result<Self> {
        let mut child = Command::new(format!("/proc/self/fd/{}", plugin.image.as_raw_fd()))
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .current_dir(work)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;

        let process = Process {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        Ok(Self {
            process: Some(process),
            id: 0,
            frame,
            policy,
        })
    }

    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
        deadline: Duration,
    ) -> io::Result<Reply<T>> {
        tokio::time::timeout(deadline, self.exchange(method, params, None))
            .await
            .map_err(|_| invalid("plugin timed out"))?
    }

    /// For work without a known length: the limit is on silence. A `progress` notification from
    /// the plugin starts it again. When it runs out, the session is closed like after a timeout
    /// and the error kind is `TimedOut`. Compatible sessions only.
    pub async fn call_with_progress<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
        silence: Duration,
    ) -> io::Result<Reply<T>> {
        if matches!(self.policy, Policy::Strict { .. }) {
            return Err(invalid("progress is not part of a strict session"));
        }
        self.exchange(method, params, Some(silence)).await
    }

    async fn exchange<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
        silence: Option<Duration>,
    ) -> io::Result<Reply<T>> {
        if let Policy::Strict { methods } = &self.policy
            && !methods.iter().any(|allowed| allowed == method)
        {
            return Err(invalid("plugin method not allowed"));
        }
        let strict = matches!(self.policy, Policy::Strict { .. });
        self.id = self
            .id
            .checked_add(1)
            .ok_or_else(|| invalid("plugin request ID exhausted"))?;
        let bytes = request(self.id, method, &params, self.frame)?;
        // Keep ownership in the future so cancellation and timeout also kill descendants.
        let mut process = self
            .process
            .take()
            .ok_or_else(|| invalid("plugin session closed"))?;
        let exchange = async {
            if strict {
                process.check_quiet()?;
            }
            limited(silence, async {
                process.input.write_all(&bytes).await?;
                process.input.flush().await
            })
            .await?;
            let answer = loop {
                let answer = limited(silence, process.read(self.frame)).await?;
                if silence.is_none() || !is_progress(&answer) {
                    break answer;
                }
            };
            if strict {
                process.check_quiet()?;
            }
            response(&answer, self.id, strict)
        };
        let result = exchange.await;
        let silent = result
            .as_ref()
            .is_err_and(|e: &io::Error| e.kind() == io::ErrorKind::TimedOut);
        if result.is_ok() || !(strict || silent) {
            self.process = Some(process);
        }
        result
    }
}

async fn limited<T>(
    silence: Option<Duration>,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match silence {
        Some(limit) => tokio::time::timeout(limit, work)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "plugin showed no progress"))?,
        None => work.await,
    }
}

fn is_progress(frame: &[u8]) -> bool {
    serde_json::from_slice::<Value>(frame)
        .is_ok_and(|v| v["jsonrpc"] == "2.0" && v["method"] == "progress" && v.get("id").is_none())
}

impl Process {
    async fn read(&mut self, frame: usize) -> io::Result<Vec<u8>> {
        let mut answer = Vec::new();
        (&mut self.output)
            .take((frame as u64).saturating_add(1))
            .read_until(b'\n', &mut answer)
            .await?;
        if answer.len() > frame || answer.last() != Some(&b'\n') {
            return Err(invalid("incomplete or oversized plugin frame"));
        }
        Ok(answer)
    }
    fn check_quiet(&self) -> io::Result<()> {
        if !self.output.buffer().is_empty()
            || rustix::io::ioctl_fionread(self.output.get_ref())? != 0
        {
            return Err(invalid("unsolicited plugin output"));
        }
        Ok(())
    }
}

// Field order is part of the existing wire format. Bound serialization as well as reading.
#[derive(Serialize)]
struct Request<'a> {
    id: u64,
    jsonrpc: &'static str,
    method: &'a str,
    params: &'a Value,
}

struct Frame {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() >= self.limit - self.bytes.len() {
            return Err(invalid("request exceeds frame limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn request(id: u64, method: &str, params: &Value, limit: usize) -> io::Result<Vec<u8>> {
    let mut frame = Frame {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(
        &mut frame,
        &Request {
            id,
            jsonrpc: "2.0",
            method,
            params,
        },
    )
    .map_err(|_| invalid("request exceeds frame limit"))?;
    frame.bytes.push(b'\n');
    Ok(frame.bytes)
}

fn response<T: DeserializeOwned>(bytes: &[u8], id: u64, strict: bool) -> io::Result<Reply<T>> {
    let mut value: Value = if strict {
        serde_json::from_slice::<Unique>(bytes).map(|v| v.0)
    } else {
        serde_json::from_slice(bytes)
    }
    .map_err(|_| invalid("invalid plugin frame"))?;
    let refused = || invalid("plugin refused request or returned an invalid response");
    if value["jsonrpc"] != "2.0" || value["id"] != id {
        return Err(refused());
    }
    let fields = value.as_object_mut().ok_or_else(refused)?;
    if strict && fields.len() != 3 {
        return Err(refused());
    }
    if let Some(mut error) = fields.remove("error") {
        if fields.contains_key("result") {
            return Err(refused());
        }
        let code = error["code"].as_i64().ok_or_else(refused)?;
        if !error["message"].is_string() {
            return Err(refused());
        }
        let error = error.as_object_mut().ok_or_else(refused)?;
        let data = error.remove("data");
        if error.len() != 2 {
            return Err(refused());
        }
        return Ok(Reply::Error { code, data });
    }
    let result = fields
        .remove("result")
        .ok_or_else(|| invalid("missing plugin result"))?;
    serde_json::from_value(result)
        .map(Reply::Result)
        .map_err(|_| invalid("invalid plugin result"))
}
