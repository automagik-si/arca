//! A workspace stays mapped until its guest has shut down and Firecracker has exited.

use std::path::Path;
use std::time::Duration;

use arca_fc_agent::Request;
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{
    API_SOCKET, Command, VSOCK_SOCKET, WORKSPACE_WAIT_TIMEOUT, WorkspaceCommand,
};
use arca_runners::launcher::LaunchError;
use serde_json::json;

use crate::Workspace;

// The guest stops the follower (including cleanup), launcher, relay, gate and
// server before flushing and unmounting its disk. Allow time for the disk as well.
const GUEST_STOP_TIMEOUT: Duration = Duration::from_secs(75);
const FIRECRACKER_ACTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    AlreadyStopped,
    Guest,
    Firecracker,
    Killed,
}

impl Workspace<'_> {
    pub fn stop(&self) -> Result<StopOutcome, LaunchError> {
        self.stop_with(|root| {
            api::agent(
                &root.join(VSOCK_SOCKET),
                &Request::WorkspaceStop,
                GUEST_STOP_TIMEOUT,
            )?;
            Ok(())
        })
    }

    pub(crate) fn stop_with(
        &self,
        shutdown: impl FnOnce(&Path) -> Result<(), LaunchError>,
    ) -> Result<StopOutcome, LaunchError> {
        let live = self.inspect()?;
        let outcome = if !live.running {
            StopOutcome::AlreadyStopped
        } else if (shutdown(&live.root).is_ok() && self.wait_for_exit().is_ok_and(|exited| exited))
            || !self.inspect()?.running
        {
            StopOutcome::Guest
        } else {
            self.stop_through_firecracker(&live.root)?
        };
        let clean = self.command(WorkspaceCommand::Clean(self.id.into()));
        match (outcome, clean) {
            (StopOutcome::Killed, Err(error)) => Err(LaunchError(format!(
                "sent SIGKILL to Firecracker; workspace cleanup failed: {error}"
            ))),
            (_, result) => result.map(|()| outcome),
        }
    }

    fn wait_for_exit(&self) -> Result<bool, LaunchError> {
        let answer = self
            .helper
            .run(&Command::Workspace(WorkspaceCommand::Wait(self.id.into())))?;
        match answer.trim() {
            "" => Ok(true),
            WORKSPACE_WAIT_TIMEOUT => Ok(false),
            _ => Err(LaunchError("invalid workspace wait response".into())),
        }
    }

    fn stop_through_firecracker(&self, root: &Path) -> Result<StopOutcome, LaunchError> {
        // A lost API response can still mean Firecracker received the request.
        let _ = api::call_waiting(
            &root.join(API_SOCKET),
            "PUT",
            "/actions",
            Some(&json!({"action_type": "SendCtrlAltDel"})),
            FIRECRACKER_ACTION_TIMEOUT,
        );
        if self.wait_for_exit()? {
            return Ok(StopOutcome::Firecracker);
        }
        let answer = self
            .helper
            .run(&Command::Workspace(WorkspaceCommand::Kill(self.id.into())))?;
        match answer.trim() {
            "true" => Ok(StopOutcome::Killed),
            "false" => Ok(StopOutcome::Firecracker),
            _ => Err(LaunchError("invalid workspace kill response".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arca_runners::firecracker::helper::Helper;
    use serde_json::Value;
    use std::fs;
    use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    enum WaitResult {
        Exited,
        TimedOut,
        Failed,
    }

    struct StopHelper {
        root: PathBuf,
        wait_result: WaitResult,
        state: Mutex<(bool, Vec<&'static str>)>,
    }

    impl Helper for StopHelper {
        fn run(&self, command: &Command) -> Result<String, LaunchError> {
            let mut state = self.state.lock().unwrap();
            let (running, calls) = &mut *state;
            let args = command.args();
            assert_eq!(args.first().unwrap(), "workspace");
            assert_eq!(args.last().unwrap(), "test-id");
            match args[1].as_str() {
                "inspect" => Ok(json!({"root": self.root, "running": *running}).to_string()),
                "wait" => {
                    calls.push("wait");
                    match self.wait_result {
                        WaitResult::Exited => {
                            *running = false;
                            Ok(String::new())
                        }
                        WaitResult::TimedOut => Ok(WORKSPACE_WAIT_TIMEOUT.into()),
                        WaitResult::Failed => {
                            Err(LaunchError("could not read cgroup.procs".into()))
                        }
                    }
                }
                "kill" => {
                    calls.push("kill");
                    assert!(*running);
                    *running = false;
                    Ok("true".into())
                }
                "clean" => {
                    calls.push("clean");
                    assert!(!*running);
                    Ok(String::new())
                }
                _ => panic!("unexpected helper command: {args:?}"),
            }
        }
    }

    fn accept(listener: UnixListener) -> Option<BufReader<UnixStream>> {
        use rustix::net::sockopt::{Timeout, set_socket_timeout};

        let timeout = Some(Duration::from_secs(5));
        set_socket_timeout(&listener, Timeout::Recv, timeout).unwrap();
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(timeout).unwrap();
                stream.set_write_timeout(timeout).unwrap();
                Some(BufReader::new(stream))
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                None
            }
            Err(error) => panic!("accept fake Firecracker connection: {error}"),
        }
    }

    fn assert_fallback(
        agent_reachable: bool,
        wait_result: WaitResult,
        outcome: Result<StopOutcome, &str>,
        expected_calls: &[&str],
    ) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "ws-stop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let api_path = root.join(API_SOCKET);
        let guest_path = root.join(VSOCK_SOCKET);
        let api = UnixListener::bind(&api_path).unwrap();
        let guest = agent_reachable.then(|| UnixListener::bind(&guest_path).unwrap());
        let helper = StopHelper {
            root: root.clone(),
            wait_result,
            state: Mutex::new((true, Vec::new())),
        };
        let workspace = Workspace {
            helper: &helper,
            id: "test-id",
            kernel: "vmlinux",
        };
        let result = std::thread::scope(|scope| {
            if let Some(guest) = guest {
                let helper = &helper;
                scope.spawn(move || {
                    let Some(mut stream) = accept(guest) else {
                        return;
                    };
                    let mut line = String::new();
                    if stream.read_line(&mut line).unwrap() == 0 {
                        return;
                    }
                    assert!(line.starts_with("CONNECT "));
                    stream.get_mut().write_all(b"OK 1\n").unwrap();
                    line.clear();
                    stream.read_line(&mut line).unwrap();
                    assert!(matches!(
                        serde_json::from_str::<Request>(&line).unwrap(),
                        Request::WorkspaceStop
                    ));
                    helper.state.lock().unwrap().1.push("guest refused");
                    stream
                        .get_mut()
                        .write_all(b"{\"ok\":false,\"error\":\"launcher exited 5\"}\n")
                        .unwrap();
                });
            }
            let helper = &helper;
            scope.spawn(move || {
                let Some(mut stream) = accept(api) else {
                    return;
                };
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap() == 0 {
                    return;
                }
                assert_eq!(line, "PUT /actions HTTP/1.1\r\n");
                let mut length = 0;
                loop {
                    line.clear();
                    stream.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"action_type": "SendCtrlAltDel"})
                );
                helper.state.lock().unwrap().1.push("graceful");
                stream
                    .get_mut()
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            });
            workspace.stop()
        });
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            result.as_ref().copied().map_err(|error| error.0.as_str()),
            outcome
        );
        assert_eq!(helper.state.into_inner().unwrap().1, expected_calls);
    }

    #[test]
    fn guest_refusal_uses_graceful_shutdown_and_cleans() {
        assert_fallback(
            true,
            WaitResult::Exited,
            Ok(StopOutcome::Firecracker),
            &["guest refused", "graceful", "wait", "clean"],
        );
    }

    #[test]
    fn graceful_timeout_kills_then_cleans() {
        assert_fallback(
            true,
            WaitResult::TimedOut,
            Ok(StopOutcome::Killed),
            &["guest refused", "graceful", "wait", "kill", "clean"],
        );
    }

    #[test]
    fn graceful_wait_error_skips_kill_and_cleanup() {
        assert_fallback(
            true,
            WaitResult::Failed,
            Err("could not read cgroup.procs"),
            &["guest refused", "graceful", "wait"],
        );
    }

    #[test]
    fn unreachable_agent_still_uses_graceful_shutdown_and_cleans() {
        assert_fallback(
            false,
            WaitResult::Exited,
            Ok(StopOutcome::Firecracker),
            &["graceful", "wait", "clean"],
        );
    }

    #[test]
    fn guest_stop_has_time_left_to_flush_and_unmount() {
        let units = [
            include_str!("../../../images/firecracker/workspace/arca-workspace-follow.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-start.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-relay.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-gate.service"),
            include_str!("../../../images/firecracker/workspace/arca-workspace-dsh.service"),
        ];
        // Budget consecutive stops, including a separate timeout for each cleanup command.
        let stop_seconds: u64 = units
            .iter()
            .map(|unit| {
                let timeout: u64 = unit
                    .lines()
                    .find_map(|line| line.strip_prefix("TimeoutStopSec="))
                    .and_then(|value| value.strip_suffix('s'))
                    .expect("each workspace service has a stop timeout in seconds")
                    .parse()
                    .unwrap();
                let cleanup = unit
                    .lines()
                    .filter(|line| line.starts_with("ExecStopPost="))
                    .count() as u64;
                timeout * (1 + cleanup)
            })
            .sum();
        assert!(stop_seconds + 20 <= GUEST_STOP_TIMEOUT.as_secs());
    }
}
