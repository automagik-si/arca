//! The test browsers' NUL-delimited CDP connection over file descriptors 3 and 4.

use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub const WAIT: Duration = Duration::from_secs(30);
// A fresh profile can take longer to start under load than a command takes once Chrome is running.
const STARTUP_WAIT: Duration = Duration::from_secs(60);

pub struct Pipe {
    child: Child,
    input: ChildStdin,
    messages: Receiver<Value>,
    next: u64,
    log: PathBuf,
}

impl Pipe {
    pub fn launch(binary: &Path, home: &Path, log: &Path, extra_args: &[&str]) -> Self {
        fs::create_dir_all(home).expect("the browser's home");
        fs::set_permissions(home, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(r#"exec "$0" "$@" 3<&0 4>&1 </dev/null >/dev/null"#)
            .arg(binary)
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-sync",
                "--password-store=basic",
            ])
            .arg(format!(
                "--user-data-dir={}",
                home.join("profile").display()
            ))
            .args(extra_args)
            .arg("about:blank")
            .env("HOME", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(log).expect("the browser log"))
            .spawn()
            .unwrap_or_else(|error| panic!("start {}: {error}", binary.display()));
        let input = child.stdin.take().expect("the CDP input");
        let output = child.stdout.take().expect("the CDP output");
        let (sender, messages) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(output);
            let mut buffer = Vec::new();
            loop {
                buffer.clear();
                match reader.read_until(0, &mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if buffer.last() == Some(&0) {
                    buffer.pop();
                }
                if let Ok(message) = serde_json::from_slice::<Value>(&buffer)
                    && sender.send(message).is_err()
                {
                    return;
                }
            }
        });
        let mut pipe = Self {
            child,
            input,
            messages,
            next: 0,
            log: log.to_path_buf(),
        };
        pipe.send_with_wait(None, "Browser.getVersion", json!({}), STARTUP_WAIT, drop)
            .unwrap_or_else(|error| pipe.fail("Browser.getVersion", &error.to_string()));
        pipe
    }

    pub fn send(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
        event: impl FnMut(Value),
    ) -> Result<Value, Value> {
        self.send_with_wait(session, method, params, WAIT, event)
    }

    pub fn receive(&self, deadline: Instant) -> Result<Value, RecvTimeoutError> {
        self.messages
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
    }

    fn send_with_wait(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
        wait: Duration,
        mut event: impl FnMut(Value),
    ) -> Result<Value, Value> {
        self.next += 1;
        let mut message = json!({ "id": self.next, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        if let Err(error) = self.write(message) {
            self.fail(method, &format!("could not write the command ({error})"));
        }
        let deadline = Instant::now() + wait;
        loop {
            match self.receive(deadline) {
                Ok(reply) if reply["id"].as_u64() == Some(self.next) => {
                    return match reply.get("error") {
                        Some(error) => Err(error.clone()),
                        None => Ok(reply["result"].clone()),
                    };
                }
                Ok(message) => event(message),
                Err(RecvTimeoutError::Timeout) => {
                    self.fail(
                        method,
                        &format!("got no answer within {} s", wait.as_secs()),
                    );
                }
                Err(RecvTimeoutError::Disconnected) => self.fail(method, "lost the CDP connection"),
            }
        }
    }

    fn write(&mut self, message: Value) -> io::Result<()> {
        let mut bytes = message.to_string().into_bytes();
        bytes.push(0);
        self.input.write_all(&bytes)
    }

    fn fail(&mut self, method: &str, reason: &str) -> ! {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            Ok(None) => "running".to_string(),
            Err(error) => error.to_string(),
        };
        let stderr = stderr_tail(&self.log).unwrap_or_else(|error| error.to_string());
        panic!("{method} {reason} (Chrome: {status})\nChrome stderr (last 8 KiB)\n{stderr}");
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.write(json!({ "id": 0, "method": "Browser.close" }));
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn stderr_tail(path: &Path) -> io::Result<String> {
    const LIMIT: u64 = 8 * 1024;
    let mut log = File::open(path)?;
    log.seek(SeekFrom::Start(log.metadata()?.len().saturating_sub(LIMIT)))?;
    let mut bytes = Vec::new();
    log.take(LIMIT).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
