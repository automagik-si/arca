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

use crate::{Does, Failure, config::NodeConfig};
pub(crate) const ALPN: &[u8] = b"arca/vm-import/1";
pub(crate) type Protocol = (&'static [u8], Handler);

pub(crate) fn protocol(node: &NodeConfig) -> Option<Protocol> {
    if node.incus.is_some() || node.kernel.workspace_microvm.is_none() {
        return None;
    }
    let (_, helper) = crate::workspace::runner(node).ok()?;
    let helper = helper.to_vec();
    let slots = Arc::new(tokio::sync::Semaphore::new(4));
    Some((
        ALPN,
        Handler::Connection(Arc::new(move |connection| {
            let helper = helper.clone();
            let slot = slots.clone().try_acquire_owned();
            Box::pin(async move {
                let _slot = slot.map_err(|_| arca_link::Error::Runtime("VM import busy"))?;
                let (mut send, mut recv) = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    connection.accept_bi(),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or(arca_link::Error::Runtime("missing import stream"))?;
                transfer(&helper, &mut recv, &mut send)
                    .await
                    .map_err(|_| arca_link::Error::Runtime("VM import stream failed"))
            })
        })),
    ))
}

async fn transfer(
    helper: &[String],
    recv: &mut iroh::endpoint::RecvStream,
    send: &mut iroh::endpoint::SendStream,
) -> io::Result<()> {
    let (program, args) = helper
        .split_first()
        .ok_or_else(|| io::Error::other("missing helper"))?;
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .args(Command::Workspace(WorkspaceCommand::ReceiveImage).args())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut input = child.stdin.take().expect("piped stdin");
    let mut output = child.stdout.take().expect("piped stdout");
    // Dropping stdin on disconnect lets the helper sync or discard its partial.
    let upload = async {
        let _ = tokio::io::copy(recv, &mut input).await;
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
    let v: Value = raw_image::read_frame(reader)?;
    if v["ok"] != true {
        return Err(io::Error::other(
            v["error"].as_str().unwrap_or("image refused"),
        ));
    }
    Ok(v)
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
    let mut socket = UnixStream::connect(state.join(".link-control.sock"))?;
    writeln!(socket, "{}", json!({"dial":peer,"alpn":"arca/vm-import/1"}))?;
    let mut read = BufReader::new(socket.try_clone()?);
    let mut line = String::new();
    (&mut read).take(4096).read_line(&mut line)?;
    if !line.ends_with('\n') || serde_json::from_str::<Value>(&line)?["ok"] != true {
        return Err(io::Error::other("cannot dial paired import endpoint"));
    }
    raw_image::write_frame(&mut socket, &header)?;
    let offset = response(&mut read)?["offset"]
        .as_u64()
        .filter(|o| *o < header.bytes && (resume || *o == 0))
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
            "vm-import expects push PEER PATH --name NAME [--resume], list, or remove NAME".into(),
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
    let (_, cfg) = crate::load_node_config_to(&flags, does)?;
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
