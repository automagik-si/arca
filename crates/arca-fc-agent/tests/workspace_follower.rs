//! Exercise the shipped release store with fake lane, registry, provenance, and application health.

use std::path::Path;
use std::process::Command;

fn follower(scenario: &str) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../images/firecracker/workspace/tests/follower.sh");
    let output = Command::new("bash")
        .arg(script)
        .arg(scenario)
        .output()
        .expect("run the guest release follower");
    assert!(
        output.status.success(),
        "{scenario}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn verifies_and_stages_a_newer_release_beside_the_current_one() {
    follower("newer");
}

#[test]
fn the_same_release_leaves_the_disk_untouched() {
    follower("same");
}

#[test]
fn a_failed_signature_is_refused_before_fetch() {
    follower("unverified");
}

#[test]
fn the_fixed_record_must_agree_with_the_lane() {
    follower("disagreement");
}

#[test]
fn failed_health_restores_the_previous_release_and_skips_the_failed_digest() {
    follower("unhealthy");
}

#[test]
fn restarts_reuse_the_release_store_and_leave_the_workspace_data_in_place() {
    follower("restart");
}
