use std::fs;
use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arca_fc_agent::Request;
use rustix::net::sockopt::{Timeout, set_socket_timeout};

pub const TRICKLE_DEADLINE: Duration = Duration::from_millis(400);
pub const DEADLINE_MARGIN: Duration = Duration::from_millis(400);

pub fn socket_dir() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "ws-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    root
}

pub fn accept(listener: UnixListener) -> Option<BufReader<UnixStream>> {
    let timeout = Some(Duration::from_secs(5));
    set_socket_timeout(&listener, Timeout::Recv, timeout).unwrap();
    match listener.accept() {
        Ok((stream, _)) => {
            stream.set_read_timeout(timeout).unwrap();
            stream.set_write_timeout(timeout).unwrap();
            Some(BufReader::new(stream))
        }
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
        Err(error) => panic!("accept fake Firecracker connection: {error}"),
    }
}

pub fn read_guest_request(stream: &mut BufReader<UnixStream>, request: &Request) {
    let mut line = String::new();
    stream.read_line(&mut line).unwrap();
    assert_eq!(line, format!("CONNECT {}\n", arca_fc_agent::PORT));
    stream.get_mut().write_all(b"OK 1\n").unwrap();
    line.clear();
    stream.read_line(&mut line).unwrap();
    assert_eq!(&serde_json::from_str::<Request>(&line).unwrap(), request);
}

pub fn trickle_reply(stream: &mut UnixStream) {
    // Each byte arrives well inside the old idle timeout. The complete line takes 1.1 seconds.
    for byte in b"{\"ok\":true}\n" {
        if stream.write_all(&[*byte]).is_err() {
            break;
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
}
