//! Shared Firecracker Unix API and host-side device path checks.
#![forbid(unsafe_code)]

use serde_json::Value;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

pub const API_SOCKET: &str = "api.sock";
pub const FIRECRACKER_LOG: &str = "fc.log";

#[derive(Debug)]
pub struct ApiError(pub String);

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ApiError {}

fn connect(socket: &Path, timeout: Duration) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

/// How long one API or agent call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Waits until something accepts on `socket`, up to `wait`.
pub fn wait_socket(socket: &Path, wait: Duration) -> Result<(), ApiError> {
    let until = Instant::now() + wait;
    loop {
        match UnixStream::connect(socket) {
            Ok(_) => return Ok(()),
            Err(error) if Instant::now() >= until => {
                return Err(ApiError(format!(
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
) -> Result<String, ApiError> {
    call_waiting(socket, method, path, body, CALL_TIMEOUT)
}

/// [`call`], waiting up to `timeout` for the answer: a full snapshot writes the class's whole memory first.
pub fn call_waiting(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<String, ApiError> {
    let failed = |error: std::io::Error| ApiError(format!("Firecracker {method} {path}: {error}"));
    let mut stream = connect(socket, timeout).map_err(failed)?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(failed)?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).map_err(failed)?;
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| {
            ApiError(format!(
                "Firecracker {method} {path}: no status in {status:?}"
            ))
        })?;
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).map_err(failed)?;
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
    reader.read_exact(&mut answer).map_err(failed)?;
    let answer = String::from_utf8_lossy(&answer).into_owned();
    if (200..300).contains(&code) {
        Ok(answer)
    } else {
        Err(ApiError(format!(
            "Firecracker {method} {path} answered {code}: {answer}"
        )))
    }
}

pub fn validate_block_device_path(path: &Path) -> Result<(), String> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let digits = bytes
        .strip_prefix(b"/dev/rbd")
        .or_else(|| bytes.strip_prefix(b"/dev/drbd"));
    if bytes.len() <= 32
        && digits.is_some_and(|digits| {
            !digits.is_empty()
                && (digits.len() == 1 || digits[0] != b'0')
                && digits.iter().all(u8::is_ascii_digit)
        })
    {
        Ok(())
    } else {
        Err("expected a canonical /dev/rbd<N> or /dev/drbd<N> block device".into())
    }
}

/// The most of Firecracker's log a failure quotes.
const LOG_QUOTED: u64 = 64 * 1024;

/// Firecracker's log in a jail: the tail of a regular log or the data buffered in its FIFO,
/// read without waiting for more and without following a link.
pub fn firecracker_log(root: &Path) -> String {
    use rustix::fs::{Mode, OFlags};
    use std::io::{Read as _, Seek as _, SeekFrom};
    use std::os::unix::fs::FileTypeExt as _;
    let Ok(fd) = rustix::fs::open(
        root.join(FIRECRACKER_LOG),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return String::new();
    };
    let mut file = std::fs::File::from(fd);
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    if meta.is_file() {
        if file
            .seek(SeekFrom::Start(meta.len().saturating_sub(LOG_QUOTED)))
            .is_err()
        {
            return String::new();
        }
    } else if !meta.file_type().is_fifo() {
        return String::new();
    }
    let mut kept = Vec::new();
    // An empty FIFO with its writer open answers "would block": the end of what it holds.
    let _ = file.take(LOG_QUOTED).read_to_end(&mut kept);
    String::from_utf8_lossy(&kept).trim().to_string()
}
