//! Operator command and paired Link endpoint for Firecracker hot migration.
use arca_fc_migrate::transport::{FramedStream, MIGRATE_ALPN, MigrateFrame, MigrationStream};
use arca_link::{Error, Handler, State};
use arca_mvm_engine::helper::{
    Command, ExecHelper, Helper, WorkspaceCommand, workspace::validate_id,
};
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use crate::{
    Does, Failure,
    config::NodeConfig,
    raw_import::{self, Protocol},
};

const ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);
const WIRE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) fn protocol(helper: Arc<[String]>, state_dir: PathBuf) -> Protocol {
    let slots = Arc::new(tokio::sync::Semaphore::new(4));
    let handler = Handler::Connection(Arc::new(move |connection| {
        let helper = helper.clone();
        let state = state_dir.clone();
        let slot = slots.clone().try_acquire_owned();
        Box::pin(async move {
            let _slot = slot.map_err(|_| Error::Runtime("Firecracker migration busy"))?;
            let (mut send, mut recv) = timeout(ADMISSION_TIMEOUT, connection.accept_bi())
                .await
                .map_err(|_| Error::Runtime("missing Firecracker migration stream"))?
                .map_err(|_| Error::Runtime("cannot accept Firecracker migration stream"))?;
            if let Err(error) = receive(
                &helper,
                &state,
                connection.remote_id().to_string(),
                &mut recv,
                &mut send,
            )
            .await
            {
                let mut stream = FramedStream::new(tokio::io::join(tokio::io::empty(), &mut send));
                let reply = MigrateFrame::Failed {
                    message: error.to_string().chars().take(512).collect(),
                    target_stopped: false,
                };
                let _ = timeout(ADMISSION_TIMEOUT, stream.send(reply)).await;
            }
            let _ = send.finish();
            let _ = timeout(ADMISSION_TIMEOUT, send.stopped()).await;
            Ok(())
        })
    }));
    (MIGRATE_ALPN, handler)
}

async fn receive(
    helper: &[String],
    state: &Path,
    peer: String,
    recv: &mut iroh::endpoint::RecvStream,
    send: &mut iroh::endpoint::SendStream,
) -> io::Result<()> {
    let start = {
        let mut stream = FramedStream::new(tokio::io::join(&mut *recv, tokio::io::sink()));
        timeout(ADMISSION_TIMEOUT, stream.recv())
            .await?
            .map_err(io::Error::other)?
    };
    // The trial of a machine that arrives cold is its daemon's work.
    let arrives = match &start {
        MigrateFrame::ColdStart { request } if request.last => Some(json!({
            "op": "trial", "digest": request.plan, "id": request.workspace.to_string(),
        })),
        _ => None,
    };
    relay_target(helper, state, peer.clone(), start, recv, send).await?;
    if let Some(request) = arrives {
        // The source asks as well, so nothing depends on this answer.
        let tell = crate::handlers::cold_move::link::forward(state, &peer, &request);
        let _ = timeout(ADMISSION_TIMEOUT, tell).await;
    }
    Ok(())
}

async fn relay_target(
    helper: &[String],
    state: &Path,
    peer: String,
    start: MigrateFrame,
    recv: &mut iroh::endpoint::RecvStream,
    send: &mut iroh::endpoint::SendStream,
) -> io::Result<()> {
    // Only names the workspace to lock. The helper checks the frame itself.
    let id = match &start {
        MigrateFrame::HotStart { request } => request.workspace,
        MigrateFrame::ColdStart { request } => request.workspace,
        MigrateFrame::Proof { cert, .. } => cert.tuple.workspace_id,
        _ => return Err(io::Error::other("expected Firecracker migration request")),
    }
    .to_string();
    validate_id(&id).map_err(io::Error::other)?;
    let _lock = lock_lifecycle_async(state, &id).await?;
    let mut child =
        raw_import::image_helper(helper, WorkspaceCommand::HotReceive { id, peer })?.spawn()?;
    let mut input = child.stdin.take().expect("helper stdin");
    let mut output = child.stdout.take().expect("helper stdout");
    let mut start_pipe = FramedStream::new(tokio::io::join(tokio::io::empty(), &mut input));
    if let Err(error) = start_pipe.send(start).await {
        drop(input);
        let _ = child.wait().await;
        return Err(io::Error::other(error));
    }
    // The helper can stop safely on pipe EOF. Keep it alive long enough to do so.
    let upload = async {
        let _ = tokio::io::copy(recv, &mut input).await;
        drop(input);
    };
    let reply = tokio::io::copy(&mut output, send);
    tokio::pin!(reply);
    let transfer = tokio::select! {
        result = &mut reply => result,
        () = upload => reply.await,
    };
    let status = child.wait().await?;
    transfer?;
    if !status.success() {
        return Err(io::Error::other("Firecracker receiving helper failed"));
    }
    Ok(())
}

pub(crate) fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    let usage = || {
        Failure::Usage("fc-migrate expects prepare SOURCE_PEER WORKSPACE_ID --network JSON [--rootfs IMAGE], send TARGET_PEER WORKSPACE_ID [--no-precopy], settle TARGET_PEER WORKSPACE_ID, status WORKSPACE_ID, or finish WORKSPACE_ID".into())
    };
    let (action, peer, id, flags) = match args {
        [action, id, flags @ ..] if ["finish", "status"].contains(&action.as_str()) => {
            (action.as_str(), None, id, flags)
        }
        [action, peer, id, flags @ ..] => (action.as_str(), Some(peer), id, flags),
        _ => return Err(usage()),
    };
    validate_id(id).map_err(|_| {
        Failure::Usage(
            "expected the ID of a workspace or an imported machine, svc_ and 32 hex digits; runner jobs and CX sessions cannot move".into(),
        )
    })?;
    let flags = match action {
        "prepare" => crate::parse_flags(flags, &["config", "network", "rootfs"], &[])?,
        "send" => crate::parse_flags(flags, &["config"], &["no-precopy"])?,
        "settle" | "finish" | "status" => crate::parse_flags(flags, &["config"], &[])?,
        _ => return Err(usage()),
    };
    let does = match action {
        "status" => Does::Reads,
        "finish" => Does::Removes,
        _ => Does::Acts,
    };
    let (_, cfg) = crate::load_node_config_to(&flags, does)?;
    let live = (cfg.kernel.workspace_microvm.as_ref()).is_some_and(|spaces| spaces.live_move);
    if ["prepare", "send"].contains(&action) && !live {
        return Err(Failure::Refused(
            "moving a running guest is an experiment that is off on this host: kernel.workspaceMicrovm.liveMove turns it on, and guests started after that can move. instance_move moves an imported virtual machine without it".into(),
        ));
    }
    let helper = helper(&cfg)?;
    if action == "status" {
        // Without the lifecycle lock, so that it also answers during a move.
        let text = ExecHelper::new(helper.to_vec())
            .and_then(|helper| {
                helper.run(&Command::Workspace(WorkspaceCommand::HotStatus(id.clone())))
            })
            .map_err(runtime_error)?;
        return serde_json::from_str(&text).map_err(runtime_error);
    }
    let _lock = crate::workspace::lock_lifecycle(&cfg.state_dir, id)
        .map_err(|error| runtime_error(refusal(&error)))?;
    let run = |command| {
        ExecHelper::new(helper.to_vec())
            .and_then(|helper| helper.run(&Command::Workspace(command)))
            .map_err(runtime_error)
    };
    let id = id.clone();
    let Some(peer) = peer else {
        run(WorkspaceCommand::HotFinish(id))?;
        return Ok(Some(json!({"finished": true})));
    };
    let peer_id = paired(&cfg, peer)?;
    let command = match action {
        "prepare" => {
            let network = serde_json::from_str(flags.required("network")?)
                .map_err(|_| Failure::Usage("invalid workspace network JSON".into()))?;
            run(WorkspaceCommand::HotPrepare {
                id,
                peer: peer_id,
                network,
                rootfs: flags.value("rootfs").map(str::to_owned),
            })?;
            return Ok(Some(json!({"prepared": true})));
        }
        "send" => WorkspaceCommand::HotSend {
            id,
            peer: peer_id,
            precopy: !flags.switch("no-precopy"),
        },
        _ => WorkspaceCommand::HotSettle { id, peer: peer_id },
    };

    let result = carry(&cfg, peer, command, true, &mut |_| ())?;
    match result {
        MigrateFrame::HotResult {
            result: Err(failure),
        } => Err(Failure::Tool(
            serde_json::to_value(failure).map_err(runtime_error)?,
        )),
        MigrateFrame::HotResult {
            result: Ok(receipt),
        } => serde_json::to_value(receipt)
            .map(Some)
            .map_err(runtime_error),
        MigrateFrame::SettleResult { result } => {
            serde_json::to_value(result.map_err(runtime_error)?)
                .map(Some)
                .map_err(runtime_error)
        }
        _ => Err(Failure::Runtime("unexpected helper reply".into())),
    }
}

/// Run a source helper command against the paired node, and return the helper's own result.
/// `watch` sees each frame that goes over.
pub(crate) fn carry(
    cfg: &NodeConfig,
    peer: &str,
    command: WorkspaceCommand,
    interactive: bool,
    watch: &mut (dyn FnMut(&MigrateFrame) + Send),
) -> Result<MigrateFrame, Failure> {
    let helper = helper(cfg)?;
    let settles = matches!(command, WorkspaceCommand::HotSettle { .. });
    let socket = match raw_import::dial(&cfg.state_dir, peer, MIGRATE_ALPN) {
        Ok((_, reply)) if !reply.buffer().is_empty() => {
            return Err(Failure::Runtime(
                "unexpected data before migration request".into(),
            ));
        }
        Ok((socket, _)) => socket,
        // What is already decided needs no answer. The helper knows whether
        // it is, and says so when it needs the other host.
        Err(_) if settles => std::os::unix::net::UnixStream::pair()
            .map(|(closed, _)| closed)
            .map_err(runtime_error)?,
        Err(error) => return Err(runtime_error(error)),
    };
    socket.set_nonblocking(true).map_err(runtime_error)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(runtime_error)?;
    runtime
        .block_on(async {
            let socket = tokio::net::UnixStream::from_std(socket)?;
            // Only a command on a terminal ends with Ctrl-C. The daemon has its own signals.
            let interrupt = async {
                if interactive {
                    let _ = tokio::signal::ctrl_c().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            source(socket, helper, command, interrupt, watch).await
        })
        .map_err(runtime_error)
}

/// The Link identity of the one paired node with this name.
pub(crate) fn paired(cfg: &NodeConfig, name: &str) -> Result<String, Failure> {
    let state = State::new(&cfg.state_dir).map_err(crate::cmd_link::failure)?;
    let peers = state.peers().map_err(crate::cmd_link::failure)?;
    let mut matching = peers.into_iter().filter(|peer| peer.name == name);
    matching
        .next()
        .filter(|_| matching.next().is_none())
        .map(|peer| peer.id)
        .ok_or_else(|| Failure::Config("the peer must name one paired node".into()))
}

fn helper(cfg: &NodeConfig) -> Result<&[String], Failure> {
    if cfg.kernel.workspace_microvm.is_none() {
        return Err(Failure::Config(
            "Firecracker workspaces are disabled on this node".into(),
        ));
    }
    crate::workspace::runner(cfg)
        .map(|(_, helper)| helper)
        .map_err(|error| runtime_error(refusal(&error)))
}

fn refusal(error: &arca_mcp::CallError) -> &str {
    error
        .refusal()
        .map_or("workspace migration refused", |(_, message)| message)
}

fn runtime_error(error: impl std::fmt::Display) -> Failure {
    Failure::Runtime(error.to_string())
}

async fn source(
    socket: tokio::net::UnixStream,
    helper: &[String],
    command: WorkspaceCommand,
    interrupt: impl Future<Output = ()>,
    watch: &mut (dyn FnMut(&MigrateFrame) + Send),
) -> io::Result<MigrateFrame> {
    let mut child = raw_import::image_helper(helper, command)?
        .process_group(0)
        .spawn()?;
    let input = child.stdin.take().expect("helper stdin");
    let output = child.stdout.take().expect("helper stdout");
    let (reader, writer) = socket.into_split();
    let result = relay_source(input, output, reader, writer, interrupt, watch).await;
    if !child.wait().await?.success() {
        return Err(io::Error::other(
            "Firecracker source helper exited without a verified outcome",
        ));
    }
    result
}

async fn relay_source(
    mut input: impl AsyncWrite + Unpin,
    output: impl AsyncRead + Unpin + Send,
    mut reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin + Send,
    interrupt: impl Future<Output = ()>,
    watch: &mut (dyn FnMut(&MigrateFrame) + Send),
) -> io::Result<MigrateFrame> {
    let mut read_helper = FramedStream::new(tokio::io::join(output, tokio::io::sink()));
    let mut write_peer = FramedStream::new(tokio::io::join(tokio::io::empty(), writer));
    let (disconnected, interrupted) = tokio::sync::oneshot::channel();
    let receive = async {
        tokio::select! {
            _ = tokio::io::copy(&mut reader, &mut input) => (),
            _ = interrupted => (),
            () = interrupt => (),
        }
        drop(input);
    };
    let transmit = async {
        let mut disconnected = Some(disconnected);
        loop {
            let message = read_helper.recv().await.map_err(io::Error::other)?;
            watch(&message);
            if let MigrateFrame::HotResult { .. }
            | MigrateFrame::SettleResult { .. }
            | MigrateFrame::ColdResult { .. } = message
            {
                let _ = write_peer.into_inner().shutdown().await;
                break Ok(message);
            }
            if disconnected.is_some()
                && !matches!(
                    timeout(WIRE_TIMEOUT, write_peer.send(message)).await,
                    Ok(Ok(()))
                )
            {
                // Close the reverse pipe so the source helper observes loss and can roll back.
                let _ = disconnected.take().expect("open peer signal").send(());
            }
        }
    };
    tokio::pin!(transmit);
    tokio::select! {
        outcome = &mut transmit => outcome,
        () = receive => transmit.await,
    }
}

async fn lock_lifecycle_async(state: &Path, id: &str) -> io::Result<std::fs::File> {
    let state = state.to_path_buf();
    let id = id.to_string();
    tokio::task::spawn_blocking(move || crate::workspace::lock_lifecycle(&state, &id))
        .await
        .map_err(io::Error::other)?
        .map_err(|error| io::Error::other(refusal(&error)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn lock_lifecycle_async_does_not_block_a_single_threaded_tokio_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "arca-fc-migrate-lock-{}-{}",
            std::process::id(),
            getrandom::u64().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let id = "svc_11111111111111111111111111111111";
        let held = crate::workspace::lock_lifecycle(&dir, id).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticked = ticks.clone();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = done.clone();

        rt.block_on(async {
            let ticker = tokio::spawn(async move {
                while !finished.load(Ordering::Relaxed) {
                    ticked.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            // Let ticker arm its timer, then reset count so only ticks during lock_lifecycle_async count.
            tokio::task::yield_now().await;
            ticks.store(0, Ordering::SeqCst);
            // Keep `held` across the full 200 ms COPIED_LOCK window: no releaser race is possible.
            let err = lock_lifecycle_async(&dir, id).await.unwrap_err();
            assert!(
                err.to_string()
                    .contains("still starting, stopping or moving"),
                "unexpected lock error: {err}"
            );
            done.store(true, Ordering::Relaxed);
            ticker.await.unwrap();

            // Once released, lock_lifecycle_async acquires the lock cleanly.
            drop(held);
            let lock = lock_lifecycle_async(&dir, id).await.unwrap();
            drop(lock);
        });

        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            ticks.load(Ordering::Relaxed) >= 5,
            "current_thread runtime stalled during contended lock_lifecycle: only {} ticks",
            ticks.load(Ordering::Relaxed)
        );
    }
}
