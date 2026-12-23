//! Shutting the guests down when the host stops or restarts.
//!
//! The VM of a workspace or an imported machine runs in a cgroup of its own, outside Arca's service, so a restart of Arca
//! leaves it running. It also means that systemd does not know it: a host that stops waits 90 seconds and kills it, which
//! is a power cut for the guest. So when Arca ends because its host stops, it shuts them down first. Apps need none of
//! this: Arca stops them whenever it ends.
//!
//! This is not the owner's stop. No record of what should run changes, so the next start of Arca starts the guests again.

use std::collections::BTreeSet;
use std::fs::File;
use std::process::Command;
use std::sync::{Arc, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use arca_mcp::CallError;
use arca_microvm::stop::StopOutcome;
use serde_json::json;

use super::{InstanceLifecycle, RECOVERY_ACTION_PREFIX};
use crate::service::ServiceConfig;
use crate::workspace;

/// What the guests get, all at once. With the question to systemd before it, all of it stays under the 90 seconds that
/// systemd gives a service to stop when its unit does not say otherwise.
#[derive(Clone, Copy)]
struct Limits {
    /// A start that is under way holds its workspace until the guest is ready, which can take minutes. After this long
    /// the guest is shut down all the same.
    lock: Duration,
    /// From the beginning until every guest has shut down by itself.
    guests: Duration,
    /// The kill of what still runs then, and the cleanup after it.
    end: Duration,
}

const LIMITS: Limits = Limits {
    lock: Duration::from_secs(10),
    guests: Duration::from_secs(75),
    end: Duration::from_secs(5),
};

/// One guest's stop: its place in the list, the lock of its workspace if it was free, and how it went.
type Stop = (usize, Option<File>, Result<StopOutcome, CallError>);

/// Whether systemd is stopping the whole host, and not only Arca's service. Asked over D-Bus, so Arca's unit has to end
/// before D-Bus does.
///
/// systemd sends SIGTERM to every process of the service, also to one that starts meanwhile. So the first question can be
/// killed, and is asked again. The answer comes from systemd itself, which has sent them all by then: what starts later,
/// such as the helper that stops a guest, is left alone.
fn host_stops() -> Result<bool, String> {
    let began = Instant::now();
    loop {
        let mut command = Command::new("systemctl");
        command.arg("is-system-running");
        // It exits with 1 for every state but `running`.
        let (_, state, error) = crate::self_update::run_for(&mut command, Duration::from_secs(5))?;
        match state.trim() {
            "" | "unknown" if began.elapsed() < Duration::from_secs(1) => {
                thread::sleep(Duration::from_millis(100));
            }
            "" | "unknown" => return Err(error.trim().into()),
            state => return Ok(state == "stopping"),
        }
    }
}

impl InstanceLifecycle {
    /// What `serve` does last: when the host itself stops, every guest is shut down first. An update of Arca also ends
    /// `serve`, and must not touch a guest, so without an answer none is stopped.
    pub(crate) fn end_with_host(&self) {
        match host_stops() {
            // The locks are held until this process is gone, so that nothing starts a guest again.
            Ok(true) => std::mem::forget(self.stop_guests(LIMITS)),
            Ok(false) => {}
            Err(why) if !self.guests().is_empty() => {
                eprintln!(
                    "arca: no guest is stopped, as it is not known whether the host stops: {why}"
                );
            }
            Err(_) => {}
        }
    }

    /// Every workspace and imported machine of this node, running or not.
    fn guests(&self) -> Vec<ServiceConfig> {
        let Some((_, kernel)) = &self.workspace else {
            return Vec::new();
        };
        let kernel = kernel.lock().unwrap_or_else(PoisonError::into_inner);
        crate::handlers::service_entries(kernel.entries())
            .into_iter()
            .map(|(_, record)| record)
            .filter(|record| record.backend.is_some())
            .collect()
    }

    /// Shuts every running guest down, all at once, and kills in the end what still runs. While the caller keeps the
    /// locks it gets, no guest can be started.
    fn stop_guests(&self, limits: Limits) -> Vec<File> {
        let Some((node, _)) = &self.workspace else {
            return Vec::new();
        };
        let guests = self.guests();
        let began = Instant::now();
        let (done, stops) = mpsc::channel::<Stop>();
        let mut left = BTreeSet::new();
        for (place, guest) in guests.iter().cloned().enumerate() {
            let (node, done) = (Arc::clone(node), done.clone());
            left.insert(place);
            // Not joined: a helper that hangs must not hold the host up.
            thread::spawn(move || {
                let lock = workspace::start_lock_by(&node, &guest, began + limits.lock);
                let outcome = workspace::shut_down(&node, &guest);
                let _ = done.send((place, lock, outcome));
            });
        }
        drop(done);

        let mut locks = Vec::new();
        let mut collect = |left: &mut BTreeSet<usize>, killed: &BTreeSet<usize>, until: Instant| {
            while !left.is_empty()
                && let Ok((place, lock, outcome)) =
                    stops.recv_timeout(until.saturating_duration_since(Instant::now()))
            {
                left.remove(&place);
                let started_meanwhile = lock.is_none();
                locks.extend(lock);
                let killed = killed.contains(&place);
                self.tell_host_stop(&guests[place], outcome, killed, started_meanwhile);
            }
        };
        collect(&mut left, &BTreeSet::new(), began + limits.guests);
        let killed = left.clone();
        for place in &killed {
            let (node, guest) = (Arc::clone(node), guests[*place].clone());
            thread::spawn(move || {
                if let Err(error) = workspace::kill(&node, &guest) {
                    eprintln!("arca: workspace {}: {error:?}", guest.name);
                }
            });
        }
        // The thread that waits for the guest sees that it is gone, and cleans up.
        collect(&mut left, &killed, began + limits.guests + limits.end);
        for place in left {
            let late = Err(workspace::refused(
                "it was still running when the time was over",
            ));
            self.tell_host_stop(&guests[place], late, true, true);
        }
        locks
    }

    /// Writes down how one guest ended. Nobody waits for an answer here, so the log and the journal have it.
    fn tell_host_stop(
        &self,
        guest: &ServiceConfig,
        outcome: Result<StopOutcome, CallError>,
        killed: bool,
        was_starting: bool,
    ) {
        if was_starting {
            self.forgive_interrupted_recovery(guest);
        }
        let (outcome, words) = match outcome {
            Ok(StopOutcome::AlreadyStopped) => return,
            Ok(StopOutcome::Guest | StopOutcome::Firecracker) if !killed => {
                ("clean", "shut down cleanly".into())
            }
            Ok(_) => ("forced", "did not shut down in time and was killed".into()),
            Err(error) => ("failed", format!("did not stop: {error:?}")),
        };
        eprintln!("arca: the host stops: workspace {} {words}", guest.name);
        let row = json!({
            "kind": "host_stop", "at_ms": crate::handlers::now_ms(), "project": guest.project,
            "instance": guest.instance, "workspace_id": guest.id, "outcome": outcome,
        });
        if let Err(error) = self.append(&row) {
            eprintln!(
                "arca: the stop of workspace {} was not journalled: {error}",
                guest.name
            );
        }
    }

    /// A start that Arca was making by itself has now been cut short by the host, not by a fault. Without an end in the
    /// journal the next start of Arca would take it for one that failed, and leave the guest down.
    fn forgive_interrupted_recovery(&self, guest: &ServiceConfig) {
        let pending = match self.workspace_intent(guest) {
            Ok(intent) => intent.pending.map(|(_, ids)| ids).unwrap_or_default(),
            Err(error) => {
                eprintln!("arca: workspace {}: {error}", guest.name);
                return;
            }
        };
        for id in pending
            .iter()
            .filter(|id| id.starts_with(RECOVERY_ACTION_PREFIX))
        {
            let end = json!({
                "kind": "end", "id": id, "outcome": "host_stopped", "status": null, "code": null, "uuid": null,
            });
            if let Err(error) = self.append(&end) {
                eprintln!("arca: workspace {}: {error}", guest.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::{Barrier, Mutex};

    use arca_incus::FakeIncus;
    use arca_runners::firecracker::helper::API_SOCKET;
    use serde_json::Value;

    use super::super::tests::{answer_firecracker, workspace_fixture};
    use super::*;
    use crate::config::NodeConfig;
    use crate::desired_store::EntryChange;
    use crate::kernel::Kernel;

    /// A guest's folder is the last digit of its ID. It runs while the folder has the file `up`.
    const HELPER: &str = r#"
        dir=$1; shift
        root=$dir/${3#"${3%?}"}
        case "$1 $2" in
            'workspace inspect')
                running=false; [ ! -e "$root/up" ] || running=true
                printf '{"root":"%s","running":%s}' "$root" "$running";;
            'workspace wait')
                while [ -e "$root/up" ]; do sleep 0.02; done
                printf true;;
            'workspace kill')
                printf 'kill %s\n' "$3" >> "$dir/calls"
                rm "$root/up"; printf true;;
            'workspace clean') test ! -e "$root/up";;
            'workspace boot-imported')
                printf 'boot %s\n' "$3" >> "$dir/calls"
                touch "$root/up"; printf '{"root":"%s"}' "$root";;
            *) exit 1;;
        esac"#;
    const QUICK: Limits = Limits {
        lock: Duration::from_millis(200),
        guests: Duration::from_secs(20),
        end: Duration::from_secs(20),
    };

    struct Rig {
        dir: PathBuf,
        node: Arc<NodeConfig>,
        kernel: Arc<Mutex<Kernel>>,
        guests: Vec<ServiceConfig>,
        _incus: FakeIncus,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    impl Rig {
        /// A node with imported machines, which the owner started.
        fn new(tag: &str, guests: usize) -> Self {
            let dir = std::env::temp_dir().join(format!("arca-hs-{}-{tag}", std::process::id()));
            let (incus, node, mut kernel, workspace) = workspace_fixture(&dir, HELPER);
            let guests: Vec<ServiceConfig> = (1..=guests)
                .map(|number| {
                    let mut guest = serde_json::to_value(&workspace).unwrap();
                    guest["name"] = json!(format!("machine-{number}"));
                    guest["instance"] = guest["name"].clone();
                    guest["id"] = json!(format!("svc_{}", number.to_string().repeat(32)));
                    guest["ipv4"] = json!(format!("192.0.2.{}", number + 2));
                    guest["backend"] = json!({
                        "type": "imported", "vcpu": 1, "memMib": 512, "diskImage": "disk.ext4", "bytes": 4096,
                    });
                    serde_json::from_value(guest).unwrap()
                })
                .collect();
            for guest in &guests {
                kernel
                    .propose(
                        vec![EntryChange::Put(crate::handlers::service_entry(
                            &guest.entry_id(),
                            "arca.service",
                            serde_json::to_value(guest).unwrap(),
                        ))],
                        crate::handlers::now_ms(),
                    )
                    .unwrap();
                let lock = workspace::start_lock(&node, guest).unwrap();
                workspace::set_intended_running(&node, guest, &lock, true).unwrap();
            }
            fs::write(dir.join("calls"), []).unwrap();
            Self {
                dir,
                node: Arc::new(node),
                kernel: Arc::new(Mutex::new(kernel)),
                guests,
                _incus: incus,
            }
        }

        /// What one process of Arca has.
        fn lifecycle(&self) -> InstanceLifecycle {
            InstanceLifecycle::without_incus(&self.dir)
                .with_workspace(Arc::clone(&self.node), Arc::clone(&self.kernel))
        }

        fn root(&self, guest: &ServiceConfig) -> PathBuf {
            let id = guest.id.as_deref().unwrap();
            self.dir.join(&id[id.len() - 1..])
        }

        /// Runs a guest. At Ctrl+Alt+Del it calls `asked` and then shuts down, unless that says that it does not.
        fn run(&self, guest: &ServiceConfig, asked: impl Fn() -> bool + Send + 'static) {
            let root = self.root(guest);
            fs::create_dir(&root).unwrap();
            fs::write(root.join("up"), []).unwrap();
            let api = UnixListener::bind(root.join(API_SOCKET)).unwrap();
            thread::spawn(move || {
                for stream in api.incoming() {
                    let mut stream = BufReader::new(stream.unwrap());
                    let mut request = String::new();
                    if stream.read_line(&mut request).unwrap() == 0 {
                        continue;
                    }
                    let up = root.join("up");
                    // The only action a running guest gets is Ctrl+Alt+Del. The one of a boot starts the guest.
                    let stops =
                        request.starts_with("PUT /actions ") && !root.join("stopped").exists();
                    answer_firecracker(&request, stream);
                    if stops && asked() {
                        fs::write(root.join("stopped"), []).unwrap();
                        fs::remove_file(up).unwrap();
                    }
                }
            });
        }

        fn runs(&self, guest: &ServiceConfig) -> bool {
            self.root(guest).join("up").exists()
        }

        fn calls(&self) -> String {
            fs::read_to_string(self.dir.join("calls")).unwrap()
        }

        /// How the host's stop ended each guest, by its name.
        fn ends(&self) -> Vec<(String, String)> {
            let mut ends: Vec<_> = rows(&self.dir)
                .iter()
                .filter(|row| row["kind"] == "host_stop")
                .map(|row| {
                    let text = |field: &str| row[field].as_str().unwrap().to_owned();
                    (text("instance"), text("outcome"))
                })
                .collect();
            ends.sort();
            ends
        }
    }

    fn rows(dir: &Path) -> Vec<Value> {
        fs::read_to_string(dir.join(super::super::INSTANCE_ACTIONS_FILE))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn a_host_that_stops_shuts_its_guests_down_all_at_once_and_the_next_start_brings_them_back() {
        let rig = Rig::new("all", 3);
        let [first, second, stopped] = &rig.guests[..] else {
            unreachable!()
        };
        // Each guest ends only after both were asked, so one after the other would never end.
        let both = Arc::new(Barrier::new(2));
        for guest in [first, second] {
            let both = Arc::clone(&both);
            rig.run(guest, move || {
                both.wait();
                true
            });
        }
        let lock = workspace::start_lock(&rig.node, stopped).unwrap();
        workspace::set_intended_running(&rig.node, stopped, &lock, false).unwrap();
        drop(lock);

        let locks = rig.lifecycle().stop_guests(QUICK);
        assert!(!rig.runs(first) && !rig.runs(second));
        assert_eq!(rig.calls(), "", "nothing is killed");
        let clean = |name: &str| (name.to_owned(), "clean".to_owned());
        assert_eq!(rig.ends(), [clean("machine-1"), clean("machine-2")]);
        assert!(
            rig.guests
                .iter()
                .all(|guest| workspace::start_lock(&rig.node, guest).is_err()),
            "nothing starts a guest while the host stops"
        );

        drop(locks);
        rig.lifecycle().recover_workspaces();
        assert!(rig.runs(first) && rig.runs(second) && !rig.runs(stopped));
    }

    #[test]
    fn a_guest_that_does_not_shut_down_is_killed_when_the_time_is_over() {
        let rig = Rig::new("stubborn", 2);
        rig.run(&rig.guests[0], || true);
        rig.run(&rig.guests[1], || false);
        rig.lifecycle().stop_guests(Limits {
            guests: Duration::from_secs(2),
            ..QUICK
        });
        assert!(!rig.runs(&rig.guests[0]) && !rig.runs(&rig.guests[1]));
        let id = rig.guests[1].id.as_deref().unwrap();
        assert_eq!(rig.calls(), format!("kill {id}\n"));
        let end = |name: &str, how: &str| (name.to_owned(), how.to_owned());
        assert_eq!(
            rig.ends(),
            [end("machine-1", "clean"), end("machine-2", "forced")]
        );
    }

    #[test]
    fn a_guest_that_was_still_starting_is_shut_down_and_comes_back() {
        let rig = Rig::new("starting", 1);
        let guest = &rig.guests[0];
        rig.run(guest, || true);
        let lifecycle = rig.lifecycle();
        lifecycle
            .append(&json!({
                "kind": "begin", "id": "ia-recovery-1", "at_ms": crate::handlers::now_ms(), "action": "start",
                "project": guest.project, "instance": guest.instance, "workspace_id": guest.id,
            }))
            .unwrap();
        // The start has the lock until its process is gone.
        let starting = workspace::start_lock(&rig.node, guest).unwrap();
        lifecycle.stop_guests(QUICK);
        assert!(!rig.runs(guest));
        assert_eq!(rig.ends(), [("machine-1".into(), "clean".into())]);

        drop(starting);
        rig.lifecycle().recover_workspaces();
        assert!(rig.runs(guest));
    }
}
