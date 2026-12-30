use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use arca_microvm::{Workspace, stop::StopOutcome};
use arca_mvm_engine::helper::ExecHelper;
use serde_json::json;

const WORKSPACE_ID: &str = "svc_0123456789abcdef0123456789abcdef";
const TIMEOUT: &str = "arca-fc-helper: workspace: workspace svc_0123456789abcdef0123456789abcdef did not shut down in 30 seconds; its disk is still mapped";

// A VM with no responding guest or API socket. It exits during the wait after Kill.
const HELPER: &str = r#"
    set -eu
    root=$1
    inspection=$2
    wait_status=$3
    wait_error=$4
    shift 4
    test "$1" = workspace
    test "$3" = svc_0123456789abcdef0123456789abcdef
    printf '%s\n' "$2" >> "$root/calls"
    case "$2" in
        inspect) printf '%s\n' "$inspection" ;;
        wait)
            if test -f "$root/killed"; then
                touch "$root/stopped"
            else
                printf '%s\n' "$wait_error" >&2
                exit "$wait_status"
            fi
            ;;
        kill) touch "$root/killed"; printf 'true\n' ;;
        clean) test -f "$root/stopped" || { printf 'VM still running\n' >&2; exit 1; } ;;
        *) exit 2 ;;
    esac
"#;

fn stop_with_helper(wait_status: i32, wait_error: &str) -> (Result<StopOutcome, String>, String) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "ws-stop-helper-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let inspection = json!({"root": root, "running": true});
    let helper = ExecHelper::new(vec![
        "sh".into(),
        "-c".into(),
        HELPER.into(),
        "fake-helper".into(),
        root.to_str().unwrap().into(),
        inspection.to_string(),
        wait_status.to_string(),
        wait_error.into(),
    ])
    .unwrap();
    let workspace = Workspace {
        helper: &helper,
        id: WORKSPACE_ID,
        storage: Default::default(),
        kernel: "unused",
        live_move: false,
    };
    let result = workspace.stop().map_err(|error| error.0);
    let calls = fs::read_to_string(root.join("calls")).unwrap();
    fs::remove_dir_all(root).unwrap();
    (result, calls)
}

#[test]
fn helper_timeout_reaches_kill_then_wait_and_clean() {
    let (result, calls) = stop_with_helper(1, TIMEOUT);
    assert_eq!(
        (result, calls.as_str()),
        (
            Ok(StopOutcome::Killed),
            "inspect\ninspect\nwait\nkill\nwait\nclean\n"
        )
    );
}

#[test]
fn helper_wait_failure_returns_the_error_without_kill_or_clean() {
    let wrong_workspace = TIMEOUT.replace(WORKSPACE_ID, "svc_fedcba9876543210fedcba9876543210");
    for (status, error) in [
        (1, "arca-fc-helper: workspace: could not read cgroup.procs"),
        (2, TIMEOUT),
        (1, wrong_workspace.as_str()),
    ] {
        let (result, calls) = stop_with_helper(status, error);
        assert_eq!(
            result,
            Err(format!(
                "the root helper's workspace failed (exit status: {status}): {error}"
            ))
        );
        assert_eq!(calls, "inspect\ninspect\nwait\n");
    }
}
