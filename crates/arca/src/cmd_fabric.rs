//! Inspect declarative WireGuard configuration and its live state.
use crate::{
    Failure,
    fabric::{
        FabricPlane, FabricPlaneConfig, PeerFabricState, PlaneHealth, SystemFabricProbe,
        render_plane_config,
    },
    load_config, parse_flags, unknown_word,
};
use serde_json::{Value, json};
use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt};

pub fn fabric(args: &[String]) -> Result<Option<Value>, Failure> {
    let actions = ["check", "status"];
    let (action, args) = match args.split_first() {
        Some((action, args)) if actions.contains(&action.as_str()) => (action.as_str(), args),
        other => {
            return Err(unknown_word(
                "a fabric action",
                other.map(|(action, _)| action.as_str()),
                &actions,
            ));
        }
    };
    let switches: &[_] = if action == "check" {
        &["json", "render"]
    } else {
        &["json"]
    };
    let flags = parse_flags(args, &["config"], switches)?;
    let config = load_config(&flags)?;
    let fabric = config
        .fabric
        .ok_or_else(|| Failure::Config("fabric is not configured".into()))?;
    if action == "check" {
        let storage_key = check_key(FabricPlane::Storage, &fabric.storage)?;
        let mesh_key = check_key(FabricPlane::Mesh, &fabric.mesh)?;
        let render = flags.switch("render");
        if flags.switch("json") {
            let summary = |plane: &FabricPlaneConfig, key_present| {
                let mut report = json!({
                    "interface": plane.interface,
                    "address": plane.address,
                    "mtu": plane.mtu,
                    "listenPort": plane.listen_port,
                    "peerCount": plane.peers.len(),
                    "keyFilePresent": key_present,
                });
                if render {
                    report["rendered"] = json!(render_plane_config(plane));
                }
                report
            };
            return Ok(Some(json!({
                "valid": true,
                "storage": summary(&fabric.storage, storage_key),
                "mesh": summary(&fabric.mesh, mesh_key),
            })));
        }
        if render {
            print!(
                "{}\n{}",
                render_plane_config(&fabric.storage),
                render_plane_config(&fabric.mesh)
            );
        } else {
            for (role, plane, key_present) in [
                (FabricPlane::Storage, &fabric.storage, storage_key),
                (FabricPlane::Mesh, &fabric.mesh, mesh_key),
            ] {
                let key = if key_present {
                    "key file mode 0600"
                } else {
                    "key file absent"
                };
                println!(
                    "{} {} {} MTU {} UDP {} · {} peers · {key}",
                    role.label(),
                    plane.interface,
                    plane.address,
                    plane.mtu,
                    plane.listen_port,
                    plane.peers.len()
                );
            }
        }
        return Ok(None);
    }

    let health = fabric.probe(&SystemFabricProbe);
    if flags.switch("json") {
        return Ok(Some(json!(health)));
    }
    print_plane(FabricPlane::Storage, &health.storage);
    print_plane(FabricPlane::Mesh, &health.mesh);
    for (name, peer) in health.peers {
        match peer.state {
            PeerFabricState::BothUp => print!("{name}: both planes up"),
            PeerFabricState::SinglePlaneDegraded { degraded } => {
                print!("{name}: {} degraded", degraded.label())
            }
            PeerFabricState::BothPlanesLost => print!("{name}: both planes lost"),
        }
        println!(" · {}", peer.recommendation);
    }
    Ok(None)
}

fn check_key(role: FabricPlane, plane: &FabricPlaneConfig) -> Result<bool, Failure> {
    match fs::metadata(&plane.private_key_file) {
        Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o7027 == 0 => {
            Ok(true)
        }
        Ok(_) => Err(Failure::Config(format!(
            "fabric.{}.privateKeyFile must be a regular file without special bits, group-write or world permissions",
            role.label()
        ))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Failure::Runtime(format!(
            "cannot inspect fabric.{}.privateKeyFile ({})",
            role.label(),
            error.kind()
        ))),
    }
}

fn print_plane(role: FabricPlane, plane: &PlaneHealth) {
    let up = match plane.up {
        Some(true) => "up",
        Some(false) => "down",
        None => "unknown",
    };
    let mtu = plane
        .mtu
        .map_or_else(|| "unknown".to_owned(), |mtu| mtu.to_string());
    println!(
        "{} {} {up} · MTU {mtu} (required {})",
        role.label(),
        plane.interface,
        plane.configured_mtu
    );
    for (name, peer) in &plane.peers {
        let age = peer.handshake_age_secs.map_or_else(
            || "no recent handshake data".to_owned(),
            |secs| format!("last handshake {secs}s ago"),
        );
        let state = if peer.reachable {
            "reachable"
        } else {
            "unreachable"
        };
        println!("  {name}: {state} · {age}");
    }
    for error in &plane.errors {
        println!("  {}: {}", error.check, error.message);
    }
}
