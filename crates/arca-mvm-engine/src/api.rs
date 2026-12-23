//! Firecracker's API over its Unix socket, and the guest agent through the vsock socket: one connection per call.

use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use arca_fc_agent::{Request, Response};
use rustix::net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::Value;

use crate::LaunchError;

/// How long one API or agent call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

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
    let failed =
        |error: std::io::Error| LaunchError(format!("Firecracker {method} {path}: {error}"));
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
            LaunchError(format!(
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
        Err(LaunchError(format!(
            "Firecracker {method} {path} answered {code}: {answer}"
        )))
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
    require_agent_ok(agent_reply(vsock, request, timeout)?)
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
    let until = Instant::now() + timeout;
    let stream = agent_connect(vsock).map_err(agent_io)?;
    agent_exchange(AgentStream { stream, until }, request)
}

/// Whether the guest says that it is ready. `None` when nothing listens on `vsock`, which Firecracker does for as long
/// as the VM lives.
pub fn agent_ready(vsock: &Path, request: &Request, timeout: Duration) -> Option<bool> {
    let until = Instant::now() + timeout;
    let stream = match agent_connect(vsock) {
        Ok(stream) => stream,
        Err(error) => {
            let gone = [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused];
            return (!gone.contains(&error.kind())).then_some(false);
        }
    };
    let answer = agent_exchange(AgentStream { stream, until }, request);
    Some(answer.is_ok_and(|(answer, _)| answer.ok && answer.ready == Some(true)))
}

fn agent_connect(vsock: &Path) -> io::Result<UnixStream> {
    // A full Unix listen queue must fail immediately instead of blocking in connect.
    let fd = net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    net::connect(&fd, &SocketAddrUnix::new(vsock)?)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn agent_io(error: io::Error) -> LaunchError {
    LaunchError(format!("the guest agent: {error}"))
}

fn agent_exchange(
    mut stream: impl Read + Write,
    request: &Request,
) -> Result<(Response, Option<Vec<u8>>), LaunchError> {
    stream
        .write_all(format!("CONNECT {}\n", arca_fc_agent::PORT).as_bytes())
        .map_err(agent_io)?;
    // Firecracker answers `OK <host port>\n` once the guest accepted, byte by byte so nothing past it is read.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < 64 {
        match stream.read(&mut byte).map_err(agent_io)? {
            0 => {
                return Err(LaunchError(
                    "the guest agent is not listening yet".to_string(),
                ));
            }
            _ if byte[0] == b'\n' => break,
            _ => line.push(byte[0]),
        }
    }
    if !line.starts_with(b"OK ") {
        return Err(LaunchError(format!(
            "Firecracker's vsock answered {:?}",
            String::from_utf8_lossy(&line)
        )));
    }
    arca_fc_agent::call(stream, request).map_err(agent_io)
}

struct AgentStream {
    stream: UnixStream,
    until: Instant,
}

impl AgentStream {
    fn remaining(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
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
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The OCI workload supervised by the guest agent.
#[derive(Debug, Clone, Copy)]
pub enum WorkloadRole {
    App,
    Function,
}

/// Boots an app or function supervisor. The helper's `JailImage` command
/// must have staged the image and scratch disk in the jail.
pub fn boot_workload(
    jail: &Path,
    cpu: u32,
    mib: u64,
    tap: &str,
    role: WorkloadRole,
    image: &crate::helper::WorkloadImage,
) -> Result<(), LaunchError> {
    let socket = jail.join(crate::helper::API_SOCKET);
    wait_socket(&socket, Duration::from_secs(10))?;
    boot_workload_with(cpu, mib, tap, role, image, |path, body| {
        call(&socket, "PUT", path, Some(&body)).map(|_| ())
    })
}

fn boot_workload_with(
    cpu: u32,
    mib: u64,
    tap: &str,
    role: WorkloadRole,
    image: &crate::helper::WorkloadImage,
    mut put: impl FnMut(&str, Value) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    use crate::helper::{ROOT_DISK, WORKLOAD_DATA_DISK, WorkloadImageFormat};
    use serde_json::json;

    let role = match role {
        WorkloadRole::App => "app",
        WorkloadRole::Function => "function",
    };
    let format = match image.format() {
        WorkloadImageFormat::Erofs => "erofs",
        WorkloadImageFormat::Squashfs => "squashfs",
    };
    let boot_args = crate::BOOT_ARGS.replace(" rw ", " ro ");
    let boot_args = format!("{boot_args} arca.role={role} arca.image={format}");
    crate::boot_with(
        cpu,
        mib,
        &boot_args,
        tap,
        |put| {
            put(
                "/drives/rootfs",
                json!({
                    "drive_id": "rootfs", "path_on_host": ROOT_DISK, "is_root_device": true, "is_read_only": true,
                }),
            )?;
            match image.format() {
                WorkloadImageFormat::Erofs => {
                    put(
                        "/pmem/rootfs_erofs",
                        json!({
                            "id": "rootfs_erofs", "path_on_host": image.name(), "root_device": false, "read_only": true,
                        }),
                    )?;
                }
                WorkloadImageFormat::Squashfs => {
                    put(
                        "/drives/rootfs_squashfs",
                        json!({
                            "drive_id": "rootfs_squashfs", "path_on_host": image.name(), "is_root_device": false, "is_read_only": true,
                        }),
                    )?;
                }
            }
            put(
                "/drives/workload_data",
                json!({
                    "drive_id": "workload_data", "path_on_host": WORKLOAD_DATA_DISK, "is_root_device": false,
                    "is_read_only": false, "cache_type": "Writeback",
                }),
            )
        },
        &mut put,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{WORKLOAD_DATA_DISK, WorkloadImage};
    use serde_json::json;

    #[test]
    fn workload_root_pmem_is_read_only_with_a_separate_writable_disk() {
        let image = WorkloadImage::parse(&format!("{}.v1.erofs", "ab".repeat(32))).unwrap();
        let mut calls = Vec::new();
        boot_workload_with(1, 128, "tap", WorkloadRole::App, &image, |path, body| {
            calls.push((path.to_owned(), body));
            Ok(())
        })
        .unwrap();
        assert!(calls.contains(&("/pmem/rootfs_erofs".into(), json!({
            "id": "rootfs_erofs", "path_on_host": image.name(), "root_device": false, "read_only": true,
        }))));
        assert!(calls.contains(&("/drives/workload_data".into(), json!({
            "drive_id": "workload_data", "path_on_host": WORKLOAD_DATA_DISK, "is_root_device": false,
            "is_read_only": false, "cache_type": "Writeback",
        }))));
        let boot = &calls
            .iter()
            .find(|(path, _)| path == "/boot-source")
            .unwrap()
            .1;
        assert!(
            boot["boot_args"]
                .as_str()
                .unwrap()
                .ends_with(" arca.role=app arca.image=erofs")
        );
    }

    #[test]
    fn squashfs_is_a_read_only_virtio_block_device_before_scratch() {
        let image = WorkloadImage::parse(&format!("{}.v1.squashfs", "ab".repeat(32))).unwrap();
        let mut calls = Vec::new();
        boot_workload_with(
            1,
            128,
            "tap",
            WorkloadRole::Function,
            &image,
            |path, body| {
                calls.push((path.to_owned(), body));
                Ok(())
            },
        )
        .unwrap();
        let names: Vec<_> = calls.iter().map(|(path, _)| path.as_str()).collect();
        assert!(names.windows(3).any(|devices| {
            devices
                == [
                    "/drives/rootfs",
                    "/drives/rootfs_squashfs",
                    "/drives/workload_data",
                ]
        }));
        let block = &calls
            .iter()
            .find(|(path, _)| path == "/drives/rootfs_squashfs")
            .unwrap()
            .1;
        assert_eq!(block["path_on_host"], image.name());
        assert_eq!(block["is_read_only"], true);
    }
}
