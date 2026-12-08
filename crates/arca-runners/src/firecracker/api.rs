//! Firecracker's API over its Unix socket, and the guest agent through the vsock socket: one connection per call.

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use arca_fc_agent::{Request, Response};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::Value;

use crate::launcher::LaunchError;

/// How long one API or agent call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Error from a Firecracker API or guest agent call, together with whether any request bytes may
/// have been transmitted over a connected socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    pub error: LaunchError,
    /// `false` only when the call failed before any request bytes were written (for example
    /// `ENOENT` or `ECONNREFUSED` on `connect`, or a `before_send` refusal).
    pub sent: bool,
}

fn connect(socket: &Path, timeout: Duration) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// Waits until something accepts on `socket`, up to `wait`.
pub fn wait_socket(socket: &Path, wait: Duration) -> Result<(), LaunchError> {
    let until = Instant::now() + wait;
    loop {
        match UnixStream::connect(socket) {
            Ok(_) => return Ok(()),
            Err(error) if Instant::now() >= until => {
                return Err(LaunchError(format!(
                    "Firecracker's socket {} did not open: {error}",
                    socket.display()
                )));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

/// One API request; `Ok` for a 2xx answer, with its body.
pub fn call(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<String, LaunchError> {
    call_waiting(socket, method, path, body, CALL_TIMEOUT)
}

/// [`call`], waiting up to `timeout` for the answer: a full snapshot writes the class's whole memory first.
pub fn call_waiting(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<String, LaunchError> {
    call_waiting_tracked_before_send(socket, method, path, body, timeout, || Ok(()))
        .map_err(|failure| failure.error)
}

/// [`call_waiting`], running `before_send` after `connect` succeeds and immediately before writing
/// any request bytes, and reporting whether any request bytes may have been sent on failure.
pub fn call_waiting_tracked_before_send<F>(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
    before_send: F,
) -> Result<String, TransportError>
where
    F: FnOnce() -> Result<(), LaunchError>,
{
    let failed =
        |error: std::io::Error| LaunchError(format!("Firecracker {method} {path}: {error}"));
    let unsent = |error: LaunchError| TransportError { error, sent: false };
    let sent = |error: LaunchError| TransportError { error, sent: true };
    let until = Instant::now() + timeout;
    let mut stream = connect(socket, timeout).map_err(failed).map_err(unsent)?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    before_send().map_err(unsent)?;
    let left = remaining_until(until).map_err(failed).map_err(unsent)?;
    stream
        .set_write_timeout(Some(left))
        .map_err(failed)
        .map_err(unsent)?;
    stream
        .set_read_timeout(Some(left))
        .map_err(failed)
        .map_err(unsent)?;
    stream
        .write_all(request.as_bytes())
        .map_err(failed)
        .map_err(sent)?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader
        .read_line(&mut status)
        .map_err(failed)
        .map_err(sent)?;
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            sent(LaunchError(format!(
                "Firecracker {method} {path}: no status in {status:?}"
            )))
        })?;
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        reader
            .read_line(&mut header)
            .map_err(failed)
            .map_err(sent)?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut answer = vec![0u8; length.min(1 << 20)];
    reader
        .read_exact(&mut answer)
        .map_err(failed)
        .map_err(sent)?;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    if (200..300).contains(&code) {
        Ok(answer)
    } else {
        Err(sent(LaunchError(format!(
            "Firecracker {method} {path} answered {code}: {answer}"
        ))))
    }
}

/// Whether Firecracker still answers on its API socket.
pub fn alive(socket: &Path) -> bool {
    call(socket, "GET", "/", None).is_ok()
}

/// One request to the guest agent through Firecracker's vsock socket.
pub fn agent(
    vsock: &Path,
    request: &Request,
    timeout: Duration,
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    let stream = connect(vsock, timeout).map_err(agent_io)?;
    require_agent_ok(agent_exchange(stream, request)?)
}

/// One agent exchange under a single deadline, with a refused request returned as an error.
pub fn agent_with_deadline(
    vsock: &Path,
    request: &Request,
    timeout: Duration,
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    agent_with_deadline_tracked_before_send(vsock, request, timeout, || Ok(()))
        .map_err(|failure| failure.error)
}

/// [`agent_with_deadline`], running `before_send` after connecting and completing the Firecracker
/// vsock handshake and immediately before writing the guest request bytes, and reporting whether
/// any guest request bytes may have been sent on failure.
pub fn agent_with_deadline_tracked_before_send<F>(
    vsock: &Path,
    request: &Request,
    timeout: Duration,
    before_send: F,
) -> Result<(Response, Option<Vec<u8>>), TransportError>
where
    F: FnOnce() -> Result<(), LaunchError>,
{
    require_agent_ok(agent_reply_tracked_before_send(
        vsock,
        request,
        timeout,
        before_send,
    )?)
    .map_err(|error| TransportError { error, sent: true })
}

fn require_agent_ok(
    (answer, body): (Response, Option<Vec<u8>>),
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    if answer.ok {
        Ok((answer, body))
    } else {
        Err(LaunchError(format!(
            "the guest agent refused: {}",
            answer.error.unwrap_or_default()
        )))
    }
}

/// One agent exchange under a single deadline, including replies that refuse the request.
pub fn agent_reply(
    vsock: &Path,
    request: &Request,
    timeout: Duration,
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    agent_reply_tracked_before_send(vsock, request, timeout, || Ok(()))
        .map_err(|failure| failure.error)
}

/// [`agent_reply`], running `before_send` after connecting and completing the vsock handshake and
/// immediately before writing the guest request bytes, and reporting whether any guest request
/// bytes may have been sent on failure.
pub fn agent_reply_tracked_before_send<F>(
    vsock: &Path,
    request: &Request,
    timeout: Duration,
    before_send: F,
) -> Result<(Response, Option<Vec<u8>>), TransportError>
where
    F: FnOnce() -> Result<(), LaunchError>,
{
    let unsent = |error: io::Error| TransportError {
        error: agent_io(error),
        sent: false,
    };
    let until = Instant::now() + timeout;
    // A full Unix listen queue must fail immediately instead of blocking in connect.
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(io::Error::from)
    .map_err(unsent)?;
    let addr = SocketAddrUnix::new(vsock)
        .map_err(io::Error::from)
        .map_err(unsent)?;
    net::connect(&fd, &addr)
        .map_err(io::Error::from)
        .map_err(unsent)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false).map_err(unsent)?;
    agent_exchange_tracked_before_send(AgentStream::new(stream, until), request, before_send)
}

fn remaining_until(until: Instant) -> io::Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

fn agent_io(error: io::Error) -> LaunchError {
    LaunchError(format!("the guest agent: {error}"))
}

trait GuestStream: Read + Write {
    /// Checks any remaining deadline and arms guest-request write tracking right after
    /// `before_send` and immediately before writing the guest request bytes. An error here
    /// guarantees zero guest request bytes were attempted (`sent == false`).
    fn begin_request(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Whether the underlying socket `write` was actually attempted for guest request bytes.
    fn request_write_attempted(&self) -> bool {
        true
    }
}

impl GuestStream for UnixStream {}

fn agent_exchange(
    stream: impl GuestStream,
    request: &Request,
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    agent_exchange_tracked_before_send(stream, request, || Ok(())).map_err(|failure| failure.error)
}

fn agent_exchange_tracked_before_send<F>(
    mut stream: impl GuestStream,
    request: &Request,
    before_send: F,
) -> Result<(Response, Option<Vec<u8>>), TransportError>
where
    F: FnOnce() -> Result<(), LaunchError>,
{
    let unsent = |error: LaunchError| TransportError { error, sent: false };
    stream
        .write_all(format!("CONNECT {}\n", arca_fc_agent::PORT).as_bytes())
        .map_err(agent_io)
        .map_err(unsent)?;
    // Firecracker answers `OK <host port>\n` once the guest accepted, byte by byte so nothing past it is read.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 64 {
        match stream.read(&mut byte).map_err(agent_io).map_err(unsent)? {
            0 => {
                return Err(unsent(LaunchError(
                    "the guest agent is not listening yet".to_string(),
                )));
            }
            _ if byte[0] == b'\n' => break,
            _ => line.push(byte[0]),
        }
    }
    if !line.starts_with(b"OK ") {
        return Err(unsent(LaunchError(format!(
            "Firecracker's vsock answered {:?}",
            String::from_utf8_lossy(&line)
        ))));
    }
    before_send().map_err(unsent)?;
    stream.begin_request().map_err(agent_io).map_err(unsent)?;
    match arca_fc_agent::call(&mut stream, request) {
        Ok(reply) => Ok(reply),
        Err(error) => Err(TransportError {
            error: agent_io(error),
            sent: stream.request_write_attempted(),
        }),
    }
}

struct AgentStream {
    stream: UnixStream,
    until: Instant,
    sending_request: bool,
    request_write_attempted: bool,
}

impl AgentStream {
    fn new(stream: UnixStream, until: Instant) -> Self {
        Self {
            stream,
            until,
            sending_request: false,
            request_write_attempted: false,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        remaining_until(self.until)
    }
}

impl GuestStream for AgentStream {
    fn begin_request(&mut self) -> io::Result<()> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        self.sending_request = true;
        Ok(())
    }

    fn request_write_attempted(&self) -> bool {
        self.request_write_attempted
    }
}

impl Read for AgentStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for AgentStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.remaining()?;
        self.stream.set_write_timeout(Some(left))?;
        if self.sending_request && !buf.is_empty() {
            self.request_write_attempted = true;
        }
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn call_waiting_tracked_before_send_deadline_expired_during_admission_reports_unsent() {
        let path = std::env::temp_dir().join(format!(
            "arca-r24-http-deadline-{}-{}.sock",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let receiver = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).unwrap();
            bytes.len()
        });
        let mut admitted = false;
        let failure = call_waiting_tracked_before_send(
            &path,
            "PUT",
            "/actions",
            Some(&serde_json::json!({"action_type": "SendCtrlAltDel"})),
            Duration::from_millis(150),
            || {
                admitted = true;
                std::thread::sleep(Duration::from_millis(250));
                Ok(())
            },
        )
        .unwrap_err();
        let received = receiver.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            admitted && received == 0,
            "admitted={admitted} request_bytes={received}"
        );
        assert!(
            !failure.sent,
            "Firecracker received {received} HTTP bytes, deadline expired before write: {failure:?}"
        );
    }
}
