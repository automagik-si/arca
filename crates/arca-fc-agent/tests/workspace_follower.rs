//! Exercise the shipped release store with fake lane, registry, provenance, and application health.

use std::path::Path;
use std::process::Command;

fn run(script: &str, args: &[&str]) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../images/firecracker/workspace/tests")
        .join(script);
    let output = Command::new("bash")
        .arg(&script)
        .args(args)
        .output()
        .expect("run the guest release follower");
    assert!(
        output.status.success(),
        "{} {args:?}: {}\n{}",
        script.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn follower(scenario: &str) {
    run("follower.sh", &[scenario]);
}

#[test]
fn the_workspace_launcher_serves_and_recovers_releases() {
    run("launcher.sh", &[]);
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
