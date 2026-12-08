//! A workspace stays mapped until its guest has shut down and Firecracker has exited.

use std::path::Path;
use std::time::Duration;

use arca_fc_agent::Request;
use arca_runners::firecracker::api;
use arca_runners::firecracker::helper::{API_SOCKET, Command, VSOCK_SOCKET, WorkspaceCommand};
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

/// Failure from stopping a workspace microVM, together with whether the workspace was already
/// confirmed stopped or a shutdown request was sent before the failure occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopFailure {
    pub error: LaunchError,
    pub sent_or_stopped: bool,
}

impl Workspace<'_> {
    pub fn stop(&self) -> Result<StopOutcome, LaunchError> {
        self.stop_tracked().map_err(|failure| failure.error)
    }

    pub fn stop_tracked(&self) -> Result<StopOutcome, StopFailure> {
        self.stop_tracked_before_send(|| Ok(()))
    }

    pub fn stop_tracked_before_send(
        &self,
        before_send: impl FnMut() -> Result<(), LaunchError>,
    ) -> Result<StopOutcome, StopFailure> {
        self.stop_with_guest_timeout_tracked(GUEST_STOP_TIMEOUT, before_send)
    }

    #[cfg(test)]
    fn stop_with_guest_timeout(&self, timeout: Duration) -> Result<StopOutcome, LaunchError> {
        self.stop_with_guest_timeout_tracked(timeout, || Ok(()))
            .map_err(|failure| failure.error)
    }

    fn stop_with_guest_timeout_tracked(
        &self,
        timeout: Duration,
        before_send: impl FnMut() -> Result<(), LaunchError>,
    ) -> Result<StopOutcome, StopFailure> {
        let mut admit = Admit::new(before_send);
        let live = self.inspect().map_err(|error| StopFailure {
            error,
            sent_or_stopped: false,
        })?;
        let mut sent_or_stopped = false;
        let outcome = if !live.running {
            admit.once().map_err(|error| StopFailure {
                error,
                sent_or_stopped: false,
            })?;
            StopOutcome::AlreadyStopped
        } else {
            let guest_ok = match api::agent_with_deadline_tracked_before_send(
                &live.root.join(VSOCK_SOCKET),
                &Request::WorkspaceStop,
                timeout,
                || admit.once(),
            ) {
                Ok(_) => {
                    sent_or_stopped = true;
                    true
                }
                Err(failure) => {
                    sent_or_stopped |= failure.sent;
                    if admit.failed {
                        return Err(StopFailure {
                            error: failure.error,
                            sent_or_stopped,
                        });
                    }
                    false
                }
            };
            if guest_ok && self.wait_for_exit().is_ok_and(|exited| exited) {
                StopOutcome::Guest
            } else {
                let after = self.inspect().map_err(|error| StopFailure {
                    error,
                    sent_or_stopped,
                })?;
                if !after.running {
                    admit.once().map_err(|error| StopFailure {
                        error,
                        sent_or_stopped,
                    })?;
                    StopOutcome::Guest
                } else {
                    self.stop_through_firecracker(&live.root, &mut sent_or_stopped, &mut admit)?
                }
            }
        };
        let clean = self.command(WorkspaceCommand::Clean(self.id.into()));
        match (outcome, clean) {
            (StopOutcome::Killed, Err(error)) => Err(StopFailure {
                error: LaunchError(format!(
                    "sent SIGKILL to Firecracker; workspace cleanup failed: {error}"
                )),
                sent_or_stopped: true,
            }),
            (_, result) => result.map(|()| outcome).map_err(|error| StopFailure {
                error,
                sent_or_stopped: true,
            }),
        }
    }

    #[cfg(test)]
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
            let mut sent_or_stopped = true;
            let mut admit = Admit::new(|| Ok(()));
            self.stop_through_firecracker(&live.root, &mut sent_or_stopped, &mut admit)
                .map_err(|failure| failure.error)?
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
        self.helper.wait_for_workspace_exit(self.id)
    }

    fn stop_through_firecracker<F: FnMut() -> Result<(), LaunchError>>(
        &self,
        root: &Path,
        sent_or_stopped: &mut bool,
        admit: &mut Admit<F>,
    ) -> Result<StopOutcome, StopFailure> {
        // A lost API response can still mean Firecracker received the request; a pre-connect failure
        // (such as ENOENT or ECONNREFUSED before any bytes were written) leaves `sent_or_stopped` unchanged.
        match api::call_waiting_tracked_before_send(
            &root.join(API_SOCKET),
            "PUT",
            "/actions",
            Some(&json!({"action_type": "SendCtrlAltDel"})),
            FIRECRACKER_ACTION_TIMEOUT,
            || admit.once(),
        ) {
            Ok(_) => *sent_or_stopped = true,
            Err(failure) => {
                *sent_or_stopped |= failure.sent;
                if admit.failed {
                    return Err(StopFailure {
                        error: failure.error,
                        sent_or_stopped: *sent_or_stopped,
                    });
                }
            }
        }
        if self.wait_for_exit().map_err(|error| StopFailure {
            error,
            sent_or_stopped: *sent_or_stopped,
        })? {
            admit.once().map_err(|error| StopFailure {
                error,
                sent_or_stopped: *sent_or_stopped,
            })?;
            *sent_or_stopped = true;
            return Ok(StopOutcome::Firecracker);
        }
        admit.once().map_err(|error| StopFailure {
            error,
            sent_or_stopped: *sent_or_stopped,
        })?;
        let answer = self
            .helper
            .run_tracked(&Command::Workspace(WorkspaceCommand::Kill(self.id.into())))
            .map_err(|failure| {
                *sent_or_stopped |= failure.started;
                StopFailure {
                    error: failure.error,
                    sent_or_stopped: *sent_or_stopped,
                }
            })?;
        *sent_or_stopped = true;
        match answer.trim() {
            "true" => Ok(StopOutcome::Killed),
            "false" => Ok(StopOutcome::Firecracker),
            _ => Err(StopFailure {
                error: LaunchError("invalid workspace kill response".into()),
                sent_or_stopped: true,
            }),
        }
    }
}

struct Admit<F> {
    before_send: F,
    admitted: bool,
    failed: bool,
}

impl<F: FnMut() -> Result<(), LaunchError>> Admit<F> {
    fn new(before_send: F) -> Self {
        Self {
            before_send,
            admitted: false,
            failed: false,
        }
    }

    fn once(&mut self) -> Result<(), LaunchError> {
        if !self.admitted {
            if let Err(error) = (self.before_send)() {
                self.failed = true;
                return Err(error);
            }
            self.admitted = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_socket::{
        DEADLINE_MARGIN, TRICKLE_DEADLINE, accept, read_guest_request, socket_dir, trickle_reply,
    };
    use arca_runners::firecracker::helper::Helper;
    use serde_json::Value;
    use std::fs;
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Instant;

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

        fn wait_for_workspace_exit(&self, id: &str) -> Result<bool, LaunchError> {
            assert_eq!(id, "test-id");
            let mut state = self.state.lock().unwrap();
            let (running, calls) = &mut *state;
            calls.push("wait");
            match self.wait_result {
                WaitResult::Exited => {
                    *running = false;
                    Ok(true)
                }
                WaitResult::TimedOut => Ok(false),
                WaitResult::Failed => Err(LaunchError("could not read cgroup.procs".into())),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum GuestReply {
        Unreachable,
        Refuses,
        Trickles,
    }

    fn assert_fallback(
        guest_reply: GuestReply,
        wait_result: WaitResult,
        outcome: Result<StopOutcome, &str>,
        expected_calls: &[&str],
    ) {
        let root = socket_dir();
        let api_path = root.join(API_SOCKET);
        let guest_path = root.join(VSOCK_SOCKET);
        let api = UnixListener::bind(&api_path).unwrap();
        let guest = (!matches!(guest_reply, GuestReply::Unreachable))
            .then(|| UnixListener::bind(&guest_path).unwrap());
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
        let (result, elapsed) = std::thread::scope(|scope| {
            if let Some(guest) = guest {
                let helper = &helper;
                scope.spawn(move || {
                    let mut stream = accept(guest).expect("accept workspace stop");
                    read_guest_request(&mut stream, &Request::WorkspaceStop);
                    if matches!(guest_reply, GuestReply::Trickles) {
                        helper.state.lock().unwrap().1.push("guest trickled");
                        trickle_reply(stream.get_mut());
                    } else {
                        helper.state.lock().unwrap().1.push("guest refused");
                        stream
                            .get_mut()
                            .write_all(b"{\"ok\":false,\"error\":\"launcher exited 5\"}\n")
                            .unwrap();
                    }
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
            let started = Instant::now();
            let result = if matches!(guest_reply, GuestReply::Trickles) {
                workspace.stop_with_guest_timeout(TRICKLE_DEADLINE)
            } else {
                workspace.stop()
            };
            (result, started.elapsed())
        });
        fs::remove_dir_all(root).unwrap();
        if matches!(guest_reply, GuestReply::Trickles) {
            assert!(
                elapsed <= TRICKLE_DEADLINE + DEADLINE_MARGIN,
                "workspace stop exceeded its guest deadline before completing fallback: {elapsed:?}"
            );
        }
        assert_eq!(
            result.as_ref().copied().map_err(|error| error.0.as_str()),
            outcome
        );
        assert_eq!(helper.state.into_inner().unwrap().1, expected_calls);
    }

    #[test]
    fn workspace_stop_falls_back_by_one_deadline_for_a_trickling_reply() {
        assert_fallback(
            GuestReply::Trickles,
            WaitResult::Exited,
            Ok(StopOutcome::Firecracker),
            &["guest trickled", "graceful", "wait", "clean"],
        );
    }

    #[test]
    fn guest_refusal_uses_graceful_shutdown_and_cleans() {
        assert_fallback(
            GuestReply::Refuses,
            WaitResult::Exited,
            Ok(StopOutcome::Firecracker),
            &["guest refused", "graceful", "wait", "clean"],
        );
    }

    #[test]
    fn graceful_timeout_kills_then_cleans() {
        assert_fallback(
            GuestReply::Refuses,
            WaitResult::TimedOut,
            Ok(StopOutcome::Killed),
            &["guest refused", "graceful", "wait", "kill", "clean"],
        );
    }

    #[test]
    fn graceful_wait_error_skips_kill_and_cleanup() {
        assert_fallback(
            GuestReply::Refuses,
            WaitResult::Failed,
            Err("could not read cgroup.procs"),
            &["guest refused", "graceful", "wait"],
        );
    }

    #[test]
    fn unreachable_agent_still_uses_graceful_shutdown_and_cleans() {
        assert_fallback(
            GuestReply::Unreachable,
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
