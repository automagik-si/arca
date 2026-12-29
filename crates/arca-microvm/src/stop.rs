//! A workspace stays mapped until its guest has shut down and Firecracker has exited.

use std::path::Path;
use std::time::Duration;

use arca_fc_agent::Request;
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::api;
use arca_mvm_engine::helper::{API_SOCKET, Command, VSOCK_SOCKET, WorkspaceCommand};
use serde_json::json;

use crate::Workspace;

// The guest stops the follower (including cleanup), launcher, relay, gate and
// server before flushing and unmounting its disk. Allow time for the disk as well.
const GUEST_STOP_TIMEOUT: Duration = Duration::from_secs(75);
const FIRECRACKER_ACTION_TIMEOUT: Duration = Duration::from_secs(5);
/// How often Arca asks the helper to wait for an imported VM before it kills it. One wait is 35 seconds, which is short
/// for a guest whose services take a while to stop. Older helpers know only this wait.
const IMPORTED_WAITS: u32 = 2;
/// How long an imported VM has to shut down.
pub const IMPORTED_STOP_SECONDS: u32 = 35 * IMPORTED_WAITS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    AlreadyStopped,
    Guest,
    Firecracker,
    Killed,
}

/// Ctrl+Alt+Del on the guest's keyboard. A lost answer can still mean that Firecracker received the request.
fn press_keys(root: &Path) {
    let _ = api::call_waiting(
        &root.join(API_SOCKET),
        "PUT",
        "/actions",
        Some(&json!({"action_type": "SendCtrlAltDel"})),
        FIRECRACKER_ACTION_TIMEOUT,
    );
}

impl Workspace<'_> {
    pub fn stop_imported(&self) -> Result<StopOutcome, LaunchError> {
        let live = self.inspect()?;
        let outcome = if live.running {
            self.stop_through_firecracker(&live.root, || {
                for round in 0..IMPORTED_WAITS {
                    if round > 0 {
                        // A guest that was still booting has missed them.
                        press_keys(&live.root);
                    }
                    let wait = WorkspaceCommand::WaitImported(self.id.into());
                    let answer = self.helper.run(&Command::Workspace(wait))?;
                    if answer
                        .trim()
                        .parse()
                        .map_err(|_| LaunchError("invalid imported VM wait response".into()))?
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            })?
        } else {
            StopOutcome::AlreadyStopped
        };
        self.command(WorkspaceCommand::Clean(self.id.into(), self.storage))?;
        Ok(outcome)
    }

    pub fn stop(&self) -> Result<StopOutcome, LaunchError> {
        self.stop_with_guest_timeout(GUEST_STOP_TIMEOUT)
    }

    fn stop_with_guest_timeout(&self, timeout: Duration) -> Result<StopOutcome, LaunchError> {
        self.stop_with(|root| {
            api::agent_with_deadline(&root.join(VSOCK_SOCKET), &Request::WorkspaceStop, timeout)?;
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
            self.stop_through_firecracker(&live.root, || self.wait_for_exit())?
        };
        let clean = self.command(WorkspaceCommand::Clean(self.id.into(), self.storage));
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

    fn stop_through_firecracker(
        &self,
        root: &Path,
        wait: impl Fn() -> Result<bool, LaunchError>,
    ) -> Result<StopOutcome, LaunchError> {
        press_keys(root);
        if wait()? {
            return Ok(StopOutcome::Firecracker);
        }
        if self.kill()? {
            // Clean rechecks the live cgroup under the jail lock, including after a timeout.
            wait()?;
            Ok(StopOutcome::Killed)
        } else {
            Ok(StopOutcome::Firecracker)
        }
    }

    /// Ends the VM at once, which is a power cut for its guest. False when it had exited already.
    pub fn kill(&self) -> Result<bool, LaunchError> {
        let answer = self
            .helper
            .run(&Command::Workspace(WorkspaceCommand::Kill(self.id.into())))?;
        answer
            .trim()
            .parse()
            .map_err(|_| LaunchError("invalid workspace kill response".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_socket::{
        DEADLINE_MARGIN, TRICKLE_DEADLINE, accept, read_guest_request, socket_dir, trickle_reply,
    };
    use arca_mvm_engine::helper::Helper;
    use serde_json::Value;
    use std::fs;
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Instant;

    enum WaitResult {
        Exited,
        ExitsAtTheSecondWait,
        ExitsAfterKill,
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
            assert_eq!(args[2], "test-id");
            match args[1].as_str() {
                "wait" => {
                    assert_eq!(args[3], "35");
                    calls.push("wait");
                    let waits = calls.iter().filter(|call| **call == "wait").count();
                    *running = match self.wait_result {
                        WaitResult::Exited => false,
                        WaitResult::ExitsAtTheSecondWait => waits < 2,
                        WaitResult::ExitsAfterKill => !calls.contains(&"kill"),
                        WaitResult::TimedOut | WaitResult::Failed => true,
                    };
                    Ok((!*running).to_string())
                }
                "inspect" => Ok(json!({"root": self.root, "running": *running}).to_string()),
                "kill" => {
                    calls.push("kill");
                    assert!(*running);
                    Ok("true".into())
                }
                "clean" => {
                    calls.push("clean");
                    if *running {
                        return Err(LaunchError("workspace test-id is still running".into()));
                    }
                    Ok(String::new())
                }
                _ => panic!("unexpected helper command: {args:?}"),
            }
        }

        fn wait_for_workspace_exit(&self, id: &str) -> Result<bool, LaunchError> {
            assert_eq!(id, "test-id");
            let mut state = self.state.lock().unwrap();
            let (running, calls) = &mut *state;
            let killed = calls.contains(&"kill");
            calls.push("wait");
            match (&self.wait_result, killed) {
                (WaitResult::Exited, _) | (WaitResult::ExitsAfterKill, true) => {
                    *running = false;
                    Ok(true)
                }
                (
                    WaitResult::TimedOut
                    | WaitResult::ExitsAfterKill
                    | WaitResult::ExitsAtTheSecondWait,
                    _,
                ) => Ok(false),
                (WaitResult::Failed, _) => Err(LaunchError("could not read cgroup.procs".into())),
            }
        }
    }

    #[derive(Clone, Copy)]
    enum GuestReply {
        Unreachable,
        Refuses,
        Trickles,
        /// An imported VM.
        NoAgent,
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
        let guest = (!matches!(guest_reply, GuestReply::Unreachable | GuestReply::NoAgent))
            .then(|| UnixListener::bind(&guest_path).unwrap());
        let helper = StopHelper {
            root: root.clone(),
            wait_result,
            state: Mutex::new((true, Vec::new())),
        };
        let workspace = Workspace {
            helper: &helper,
            id: "test-id",
            storage: Default::default(),
            kernel: "vmlinux",
            live_move: false,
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
            let presses = expected_calls.iter().filter(|call| **call == "graceful");
            for api in presses.map(|_| api.try_clone().unwrap()) {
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
            }
            let started = Instant::now();
            let result = if matches!(guest_reply, GuestReply::Trickles) {
                workspace.stop_with_guest_timeout(TRICKLE_DEADLINE)
            } else if matches!(guest_reply, GuestReply::NoAgent) {
                workspace.stop_imported()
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
    fn graceful_timeout_kills_and_waits_for_exit_before_cleanup() {
        assert_fallback(
            GuestReply::Refuses,
            WaitResult::ExitsAfterKill,
            Ok(StopOutcome::Killed),
            &["guest refused", "graceful", "wait", "kill", "wait", "clean"],
        );
    }

    #[test]
    fn cleanup_refuses_a_workspace_still_running_after_kill_and_wait() {
        assert_fallback(
            GuestReply::Refuses,
            WaitResult::TimedOut,
            Err(
                "sent SIGKILL to Firecracker; workspace cleanup failed: workspace test-id is still running",
            ),
            &["guest refused", "graceful", "wait", "kill", "wait", "clean"],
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
    fn an_imported_vm_that_needs_longer_than_one_wait_is_not_killed() {
        assert_fallback(
            GuestReply::NoAgent,
            WaitResult::ExitsAtTheSecondWait,
            Ok(StopOutcome::Firecracker),
            &["graceful", "wait", "graceful", "wait", "clean"],
        );
        assert_fallback(
            GuestReply::NoAgent,
            WaitResult::ExitsAfterKill,
            Ok(StopOutcome::Killed),
            &[
                "graceful", "wait", "graceful", "wait", "kill", "wait", "clean",
            ],
        );
    }

    /// Ctrl+Alt+Del comes to the guest through an emulated AT keyboard. The script that builds the kernel stops when an
    /// option of this file does not hold.
    #[test]
    fn the_guest_kernel_has_the_keyboard_that_ctrl_alt_del_is_pressed_on() {
        let options = include_str!("../../../images/firecracker/docker.config");
        for option in ["CONFIG_SERIO_I8042=y", "CONFIG_KEYBOARD_ATKBD=y"] {
            assert!(options.lines().any(|line| line == option), "{option}");
        }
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
