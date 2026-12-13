//! Newline-delimited JSON-RPC 2.0, one in-flight request per session.
use super::*;
use crate::discovery::Verified;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{os::fd::AsRawFd, path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
};

pub struct Session {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    id: u64,
}
impl Session {
    pub fn start(plugin: &Verified, work: &Path) -> io::Result<Self> {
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
        Ok(Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            id: 0,
        })
    }
    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> io::Result<T> {
        self.id += 1;
        let mut bytes = serde_json::to_vec(
            &json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params}),
        )?;
        bytes.push(b'\n');
        if bytes.len() > FRAME {
            return Err(invalid("request exceeds frame limit"));
        }
        let exchange = async {
            self.input.write_all(&bytes).await?;
            self.input.flush().await?;
            let mut answer = Vec::new();
            (&mut self.output)
                .take(FRAME as u64 + 1)
                .read_until(b'\n', &mut answer)
                .await?;
            if answer.len() > FRAME || answer.last() != Some(&b'\n') {
                return Err(invalid("incomplete or oversized plugin frame"));
            }
            let value: Value =
                serde_json::from_slice(&answer).map_err(|_| invalid("invalid plugin frame"))?;
            if value["jsonrpc"] != "2.0" || value["id"] != self.id || value.get("error").is_some() {
                return Err(invalid(
                    "plugin refused request or returned an invalid response",
                ));
            }
            serde_json::from_value(
                value
                    .get("result")
                    .cloned()
                    .ok_or_else(|| invalid("missing plugin result"))?,
            )
            .map_err(|_| invalid("invalid plugin result"))
        };
        tokio::time::timeout(deadline(method), exchange)
            .await
            .map_err(|_| invalid("plugin timed out"))?
    }
}
impl Drop for Session {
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

// The first extract can materialize a large snapshot. Keep the allowance for every extract call.
fn deadline(method: &str) -> Duration {
    Duration::from_secs(if method == "extract" { 3600 } else { 60 })
}

#[test]
fn v1_deadlines() {
    for method in ["inspect", "plan", "verify", "rollback"] {
        assert_eq!(deadline(method), Duration::from_secs(60));
    }
    assert_eq!(deadline("extract"), Duration::from_secs(3600));
}
