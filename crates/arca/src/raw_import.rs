//! Paired Link protocol and operator commands for raw ext4 images.
use arca_link::Handler;
use arca_mvm_engine::helper::{Command, ExecHelper, Helper, WorkspaceCommand, raw_image};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::{Does, Failure, config::NodeConfig};

mod pull;
#[cfg(test)]
mod tests;

pub(crate) const ALPN: &[u8] = b"arca/vm-import/1";
const EXPORT_ALPN: &[u8] = b"arca/vm-export/1";
pub(crate) type Protocol = (&'static [u8], Handler);

pub(crate) fn protocols(node: &NodeConfig) -> Vec<Protocol> {
    if node.kernel.workspace_microvm.is_none() {
        return Vec::new();
    }
    let Ok((_, helper)) = crate::workspace::runner(node) else {
        return Vec::new();
    };
    let helper: Arc<[String]> = Arc::from(helper);
    let slots = Arc::new(tokio::sync::Semaphore::new(4));
    [ALPN, EXPORT_ALPN]
        .into_iter()
        .map(|alpn| protocol(alpn, helper.clone(), slots.clone()))
        .chain(std::iter::once(crate::fc_migrate::protocol(
            helper.clone(),
            node.state_dir.clone(),
        )))
        // Only the daemon of a node without Incus answers these.
        .chain(
            node.incus
                .is_none()
                .then(|| crate::handlers::cold_move::link::protocol(node.state_dir.clone())),
        )
        .collect()
}

fn protocol(
    alpn: &'static [u8],
    helper: Arc<[String]>,
    slots: Arc<tokio::sync::Semaphore>,
) -> Protocol {
    (
        alpn,
        Handler::Connection(Arc::new(move |connection| {
            let helper = helper.clone();
            let slot = slots.clone().try_acquire_owned();
            Box::pin(async move {
                let _slot = slot.map_err(|_| arca_link::Error::Runtime("VM transfer busy"))?;
                let (mut send, mut recv) = timeout(Duration::from_secs(10), connection.accept_bi())
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .ok_or(arca_link::Error::Runtime("missing VM transfer stream"))?;
                if alpn == EXPORT_ALPN {
                    let stopped = send.stopped();
                    tokio::select! {
                        result = serve_export(&helper, &mut recv, &mut send) =>
                            result.map_err(|_| arca_link::Error::Runtime("VM export stream failed"))?,
                        _ = stopped => return Ok(()),
                    }
                } else {
                    transfer(&helper, &mut recv, &mut send)
                        .await
                        .map_err(|_| arca_link::Error::Runtime("VM import stream failed"))?;
                }
                // An admission refusal can finish before the peer half-closes its
                // upload. Keep the receive stream alive until the reply is delivered.
                let _ = timeout(Duration::from_secs(10), send.stopped()).await;
                Ok(())
            })
        })),
    )
}

/// Preserve the length prefix when passing a frame between QUIC and the helper.
async fn frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = reader.read_u32().await?;
    if len as usize > raw_image::MAX_FRAME {
        return Err(io::Error::other("image frame too large"));
    }
    let mut bytes = vec![0; 4 + len as usize];
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    reader.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}

pub(crate) fn image_helper(
    helper: &[String],
    command: WorkspaceCommand,
) -> io::Result<tokio::process::Command> {
    let (program, args) = helper
        .split_first()
        .ok_or_else(|| io::Error::other("missing helper"))?;
    let mut child = tokio::process::Command::new(program);
    child
        .args(args)
        .args(Command::Workspace(command).args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    Ok(child)
}

async fn serve_export(
    helper: &[String],
    recv: &mut iroh::endpoint::RecvStream,
    send: &mut iroh::endpoint::SendStream,
) -> io::Result<()> {
    let request = async {
        let bytes = timeout(Duration::from_secs(10), frame(recv)).await??;
        let request: raw_image::ExportRequest = raw_image::read_frame(&mut bytes.as_slice())?;
        arca_mvm_engine::helper::workspace::validate_id(&request.id).map_err(io::Error::other)?;
        Ok::<_, io::Error>((bytes, request.id))
    };
    let Ok((bytes, id)) = request.await else {
        let mut error = Vec::new();
        raw_image::write_frame(
            &mut error,
            &json!({"ok":false,"error":"invalid or incomplete export request"}),
        )?;
        send.write_all(&error).await?;
        return send.finish().map_err(io::Error::other);
    };

    let mut child = image_helper(helper, WorkspaceCommand::ExportDisk(id))?
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child.stdin.take().expect("piped stdin");
    let mut output = child.stdout.take().expect("piped stdout");
    if let Err(error) = input.write_all(&bytes).await
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(error);
    }
    drop(input);

    let mut buffer = vec![0; raw_image::CHUNK];
    loop {
        let n = output.read(&mut buffer).await?;
        if n == 0 {
            break;
        }
        timeout(Duration::from_secs(60), send.write_all(&buffer[..n])).await??;
    }
    if !child.wait().await?.success() {
        return Err(io::Error::other("export helper failed"));
    }
    send.finish().map_err(io::Error::other)
}

async fn transfer(
    helper: &[String],
    recv: &mut iroh::endpoint::RecvStream,
    send: &mut iroh::endpoint::SendStream,
) -> io::Result<()> {
    let header = match timeout(Duration::from_secs(10), frame(recv)).await {
        Ok(Ok(header)) => header,
        _ => {
            let mut error = Vec::new();
            raw_image::write_frame(
                &mut error,
                &json!({"ok":false,"error":"invalid or incomplete import header"}),
            )?;
            send.write_all(&error).await?;
            return send.finish().map_err(io::Error::other);
        }
    };
    let mut child = image_helper(helper, WorkspaceCommand::ReceiveImage)?.spawn()?;
    let mut input = child.stdin.take().expect("piped stdin");
    let mut output = child.stdout.take().expect("piped stdout");
    input.write_all(&header).await?;
    // Rehashing the prefix of a large resume may take time. Start the body idle
    // deadline only after forwarding the helper's admission reply.
    let admission = frame(&mut output).await?;
    send.write_all(&admission).await?;
    let upload = async {
        let mut buffer = vec![0; 128 << 10];
        while let Ok(Ok(n @ 1..)) = timeout(
            Duration::from_secs(60),
            AsyncReadExt::read(recv, &mut buffer),
        )
        .await
        {
            if input.write_all(&buffer[..n]).await.is_err() {
                break;
            }
        }
        // EOF lets the helper sync a resumable partial or discard it.
        drop(input);
    };
    let reply = async {
        tokio::io::copy(&mut output, &mut *send).await?;
        send.finish().map_err(io::Error::other)
    };
    tokio::pin!(reply);
    tokio::select! {
        result = &mut reply => result?,
        () = upload => reply.await?,
    }
    if !child.wait().await?.success() {
        return Err(io::Error::other("image helper failed"));
    }
    Ok(())
}

fn response(reader: &mut impl io::Read) -> io::Result<Value> {
    accepted(raw_image::read_frame(reader)?)
}

fn accepted(v: Value) -> io::Result<Value> {
    if v["ok"] != true {
        return Err(io::Error::other(
            v["error"].as_str().unwrap_or("image refused"),
        ));
    }
    Ok(v)
}

pub(crate) fn dial(
    state: &Path,
    peer: &str,
    alpn: &[u8],
) -> io::Result<(UnixStream, BufReader<UnixStream>)> {
    let mut socket = UnixStream::connect(state.join(".link-control.sock"))?;
    let alpn = std::str::from_utf8(alpn).expect("VM transfer ALPN is ASCII");
    writeln!(socket, "{}", json!({"dial":peer,"alpn":alpn}))?;
    let mut read = BufReader::new(socket.try_clone()?);
    let mut line = String::new();
    (&mut read).take(4096).read_line(&mut line)?;
    if !line.ends_with('\n') || serde_json::from_str::<Value>(&line)?["ok"] != true {
        return Err(io::Error::other("cannot dial paired VM transfer endpoint"));
    }
    Ok((socket, read))
}

fn push(state: &Path, peer: &str, path: &str, name: &str, resume: bool) -> io::Result<Value> {
    let mut file = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    let header = raw_image::header(&mut file, name.into(), resume)?;
    let (mut socket, mut read) = dial(state, peer, ALPN)?;
    raw_image::write_frame(&mut socket, &header)?;
    let offset = response(&mut read)?["offset"]
        .as_u64()
        .filter(|o| *o <= header.bytes && (resume || *o == 0))
        .ok_or_else(|| io::Error::other("invalid resume offset"))?;
    file.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0; 128 << 10];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        socket.write_all(&buffer[..n])?;
    }
    socket.shutdown(Shutdown::Write)?;
    let receipt = response(&mut read)?;
    if receipt["sha256"] != header.sha256
        || receipt["name"] != name
        || receipt["bytes"] != header.bytes
    {
        return Err(io::Error::other("invalid import receipt"));
    }
    Ok(receipt)
}

pub(crate) fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    let usage = || {
        Failure::Usage(
            "vm-import expects push PEER PATH --name NAME [--resume], pull PEER ID OUTPUT_PATH [--resume], list, or remove NAME".into(),
        )
    };
    let (action, rest) = args.split_first().ok_or_else(usage)?;
    if action == "push" {
        let [peer, path, flags @ ..] = rest else {
            return Err(usage());
        };
        let flags = crate::parse_flags(flags, &["config", "name"], &["resume"])?;
        let name = flags.required("name")?;
        let (_, cfg) = crate::load_config_to(&flags, Does::Acts)?;
        return push(&cfg.state_dir, peer, path, name, flags.switch("resume"))
            .map(Some)
            .map_err(|e| Failure::Runtime(e.to_string()));
    }
    if action == "pull" {
        let [peer, id, output, flags @ ..] = rest else {
            return Err(usage());
        };
        arca_mvm_engine::helper::workspace::validate_id(id).map_err(Failure::Usage)?;
        let flags = crate::parse_flags(flags, &["config"], &["resume"])?;
        let (_, cfg) = crate::load_config_to(&flags, Does::Acts)?;
        return pull::pull(
            &cfg.state_dir,
            peer,
            id,
            Path::new(output),
            flags.switch("resume"),
        )
        .map(Some)
        .map_err(|e| Failure::Runtime(e.to_string()));
    }
    let (command, flags, does) = match (action.as_str(), rest) {
        ("list", flags) => (WorkspaceCommand::ListImages, flags, Does::Reads),
        ("remove", [name, flags @ ..]) if raw_image::name_ok(name) => (
            WorkspaceCommand::RemoveImage(name.clone()),
            flags,
            Does::Removes,
        ),
        _ => return Err(usage()),
    };
    let flags = crate::parse_flags(flags, &["config"], &[])?;
    let (_, cfg) = if does == Does::Reads {
        crate::load_config_to(&flags, does)
    } else {
        crate::load_node_config_to(&flags, does)
    }?;
    let (_, helper) = crate::workspace::runner(&cfg)
        .map_err(|_| Failure::Config("missing Firecracker helper".into()))?;
    let reply = ExecHelper::new(helper.to_vec())
        .and_then(|h| h.run(&Command::Workspace(command)))
        .map_err(|e| Failure::Runtime(e.to_string()))?;
    if action == "remove" {
        Ok(Some(json!({"removed":true})))
    } else {
        serde_json::from_str(&reply)
            .map(Some)
            .map_err(|e| Failure::Runtime(e.to_string()))
    }
}
