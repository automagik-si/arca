//! Where this crate sits in the workspace: the node binary links it, and the workspace keeper it starts inside each
//! guest is a member beside it. Both read the members from `cargo metadata --no-deps`, which needs no registry.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// Every member package of the workspace, as `cargo metadata` prints it.
fn members() -> Vec<Value> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(manifest)
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata prints JSON");
    metadata["packages"]
        .as_array()
        .expect("a package list")
        .clone()
}

fn member(name: &str) -> Option<Value> {
    members()
        .into_iter()
        .find(|package| package["name"] == name)
}

#[test]
fn the_node_binary_links_this_crate() {
    let arca = member("arca").expect("the node binary is a member");
    let links = arca["dependencies"]
        .as_array()
        .expect("a dependency list")
        .iter()
        .any(|dep| dep["name"] == "arca-microvm" && dep["kind"].is_null());
    assert!(links, "arca declares arca-microvm as a normal dependency");
}

#[test]
fn the_workspace_keeper_is_a_member_with_a_library() {
    let keeper = member("arca-ws-keeper").expect("arca-ws-keeper is a workspace member");
    let library = keeper["targets"]
        .as_array()
        .expect("a target list")
        .iter()
        .any(|target| {
            target["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "lib"))
        });
    assert!(library, "arca-ws-keeper has a library target");
}
