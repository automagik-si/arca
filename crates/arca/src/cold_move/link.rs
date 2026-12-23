//! How the daemons of two paired nodes speak about a move: one JSON line there, one back, over Arca Link.
//!
//! The Link process holds no kernel. It adds the peer's identity, which the connection proves, and passes the line to
//! the daemon's own socket in the state directory.
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arca_link::{Error, Handler};
use arca_mcp::CallError;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::timeout;

use crate::raw_import::{self, Protocol};

const ALPN: &[u8] = b"arca/vm-move/1";
const SOCKET: &str = ".vm-move.sock";
const MAX_LINE: u64 = 8 << 20;
/// An `open` makes tenants and records for a whole batch.
const ANSWER_WAIT: Duration = Duration::from_secs(300);
const REQUEST_WAIT: Duration = Duration::from_secs(15);
const MAX_CALLS: usize = 16;

/// Answers one request of the peer with this Link identity.
pub(crate) type Answer = Arc<dyn Fn(&str, &Value) -> Result<Value, CallError> + Send + Sync>;

/// Why the other node gave no answer to act on.
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum AskError {
    /// It may or may not have received the request.
    Unreachable(String),
    Refused {
        code: String,
        message: String,
    },
}

impl std::fmt::Display for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(why) => write!(f, "the other node did not answer: {why}"),
            Self::Refused { message, .. } => f.write_str(message),
        }
    }
}

/// Ask the paired node with this name. The source of a move does.
#[allow(dead_code)]
pub(crate) fn ask(state: &Path, peer: &str, request: &Value) -> Result<Value, AskError> {
    let answer = || -> io::Result<Value> {
        let (mut socket, mut read) = raw_import::dial(state, peer, ALPN)?;
        socket.set_read_timeout(Some(ANSWER_WAIT))?;
        socket.set_write_timeout(Some(REQUEST_WAIT))?;
        writeln!(socket, "{request}")?;
        line(&mut read)
    };
    open(answer().map_err(|error| AskError::Unreachable(error.to_string()))?)
}

#[cfg_attr(not(test), allow(dead_code))]
fn open(mut reply: Value) -> Result<Value, AskError> {
    if let Some(ok) = reply.get_mut("ok") {
        return Ok(ok.take());
    }
    let word = |key: &str| reply["refused"][key].as_str().map(str::to_string);
    match (word("code"), word("message")) {
        (Some(code), Some(message)) => Err(AskError::Refused { code, message }),
        _ => Err(AskError::Unreachable("its answer does not read".into())),
    }
}

fn line(read: &mut impl io::BufRead) -> io::Result<Value> {
    let mut text = String::new();
    read.take(MAX_LINE).read_line(&mut text)?;
    if !text.ends_with('\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(serde_json::from_str(&text)?)
}

/// The Link process's side: every request of a paired node goes to the daemon with this state directory.
pub(crate) fn protocol(state: PathBuf) -> Protocol {
    let handler = Handler::Connection(Arc::new(move |connection| {
        let state = state.clone();
        Box::pin(async move {
            let (mut send, recv) = timeout(REQUEST_WAIT, connection.accept_bi())
                .await
                .map_err(|_| Error::Runtime("missing move request"))?
                .map_err(|_| Error::Runtime("cannot accept a move request"))?;
            let relay = async {
                let mut text = String::new();
                tokio::io::BufReader::new(recv)
                    .take(MAX_LINE)
                    .read_line(&mut text)
                    .await?;
                let request: Value = serde_json::from_str(&text)?;
                forward(&state, &connection.remote_id().to_string(), &request).await
            };
            let reply = match timeout(ANSWER_WAIT, relay).await {
                Ok(Ok(reply)) => reply,
                // Without a daemon there is no decision, so the other node must ask again.
                Ok(Err(_)) | Err(_) => return Err(Error::Runtime("no answer to a move request")),
            };
            send.write_all(reply.as_bytes())
                .await
                .map_err(|_| Error::Runtime("cannot answer a move request"))?;
            let _ = send.finish();
            let _ = timeout(REQUEST_WAIT, send.stopped()).await;
            Ok(())
        })
    }));
    (ALPN, handler)
}

/// Pass a request to this node's daemon, and return its line.
pub(crate) async fn forward(state: &Path, peer: &str, request: &Value) -> io::Result<String> {
    let mut socket = tokio::net::UnixStream::connect(state.join(SOCKET)).await?;
    let asked = format!("{}\n", json!({"peer": peer, "request": request}));
    socket.write_all(asked.as_bytes()).await?;
    let mut reply = String::new();
    tokio::io::BufReader::new(socket)
        .take(MAX_LINE)
        .read_line(&mut reply)
        .await?;
    if reply.ends_with('\n') {
        Ok(reply)
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// The daemon's side. The caller holds the state directory's exclusive lock, so an old socket is a dead one.
pub(crate) fn serve(state: &Path, answer: Answer) -> io::Result<()> {
    let path = state.join(SOCKET);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&path)?,
        Ok(_) => return Err(io::Error::other("the move socket's path is not a socket")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let calls = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("arca-vm-move".into())
        .spawn(move || {
            for socket in listener.incoming().flatten() {
                if calls.fetch_add(1, Ordering::AcqRel) >= MAX_CALLS {
                    calls.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let (answer, done) = (answer.clone(), calls.clone());
                let spawned = std::thread::Builder::new()
                    .name("arca-vm-move-call".into())
                    .spawn(move || {
                        let _ = reply(socket, &answer);
                        done.fetch_sub(1, Ordering::AcqRel);
                    });
                if spawned.is_err() {
                    calls.fetch_sub(1, Ordering::AcqRel);
                }
            }
        })?;
    Ok(())
}

fn reply(mut socket: UnixStream, answer: &Answer) -> io::Result<()> {
    socket.set_read_timeout(Some(REQUEST_WAIT))?;
    socket.set_write_timeout(Some(REQUEST_WAIT))?;
    let asked = line(&mut BufReader::new(&socket))?;
    let peer = asked["peer"].as_str().unwrap_or_default();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        answer(peer, &asked["request"])
    }));
    let reply = match result {
        Ok(Ok(value)) => json!({"ok": value}),
        Ok(Err(error)) => {
            let (code, message) = error
                .refusal()
                .unwrap_or(("Internal", "the other node could not complete the request"));
            json!({"refused": {"code": code, "message": message}})
        }
        Err(_) => return Err(io::Error::other("the answer panicked")),
    };
    writeln!(socket, "{reply}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_learns_who_asks_and_the_asker_what_was_refused() {
        let dir = std::env::temp_dir().join(format!("arca-vm-move-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let answer: Answer = Arc::new(|peer, request| match request["op"].as_str() {
            Some("who") => Ok(json!(peer)),
            _ => Err(crate::workspace::refused("no such op")),
        });
        serve(&dir, answer.clone()).unwrap();
        // A daemon that starts again takes the old socket's place.
        serve(&dir, answer).unwrap();
        let mode = std::fs::metadata(dir.join(SOCKET))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ask = |op: &str| {
            let reply = runtime.block_on(forward(&dir, "peer-1", &json!({"op": op})));
            open(serde_json::from_str(&reply.unwrap()).unwrap())
        };
        assert_eq!(ask("who").unwrap(), json!("peer-1"));
        assert!(matches!(
            ask("other"),
            Err(AskError::Refused { message, .. }) if message == "no such op"
        ));
        assert!(matches!(
            open(json!({"new": 1})),
            Err(AskError::Unreachable(_))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
