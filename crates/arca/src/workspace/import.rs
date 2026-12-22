use super::*;

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use arca_api::Scope;
use arca_incus::{InstanceState, StateAction, StateChanger, migrate::MoveWriter};
use arca_kernel::canon::{Digest, canonical_json};
use arca_kernel::ownership::KERNEL_ENTRY_KEY;
use arca_mcp::{Caller, ToolHandler};
use serde::{Deserialize, Serialize};

use crate::lifecycle::InstanceLifecycle;
use crate::service::{ADDRESS_KEY, TEMPLATE_KEY, VM_KIND};

pub(crate) const VERB: &str = "workspace_import";

pub(crate) struct Import(pub Option<std::sync::Arc<InstanceLifecycle>>);

impl ToolHandler for Import {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        if caller.scope < Scope::Admin
            || caller.limits.tenant.is_some()
            || caller.limits.services.is_some()
        {
            return Err(CallError::Forbidden { verb: VERB.into() });
        }
        let field = |key: &str| {
            args[key]
                .as_str()
                .ok_or_else(|| CallError::Invalid(format!("{key} is required")))
        };
        self.0
            .as_ref()
            .ok_or_else(|| refused("workspace import requires a kernel-mode node"))?
            .workspace_import(field("tenant")?, field("name")?, field("phase")?)
    }
}

pub(crate) fn eligible(config: &ServiceConfig) -> bool {
    config.template == TEMPLATE
        && config
            .vm
            .as_ref()
            .and_then(|vm| vm.guest_settings())
            .is_some_and(|settings| settings["reach"] == "cloud")
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    Copying,
    Firecracker,
    RollingBack,
}

#[derive(Serialize, Deserialize)]
struct Cutover {
    original: Entry,
    id: String,
    ticket: String,
    uuid: String,
    autostart: String,
    phase: Phase,
}

fn marker(node: &NodeConfig, config: &ServiceConfig) -> PathBuf {
    // The entry ID is already used to locate this service's secrets and progress.
    node.state_dir
        .join(format!("workspace-import-{}.json", config.entry_id()))
}

fn load(path: &Path) -> Result<Option<Cutover>, CallError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(refused),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(refused(error)),
    }
}

fn save(path: &Path, cutover: &Cutover) -> Result<(), CallError> {
    let staging = path.with_extension("tmp");
    match fs::remove_file(&staging) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(refused(error)),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)
        .map_err(refused)?;
    serde_json::to_writer(&mut file, cutover).map_err(refused)?;
    file.flush()
        .and_then(|()| file.sync_all())
        .map_err(refused)?;
    fs::rename(staging, path).map_err(refused)?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> Result<(), CallError> {
    File::open(path.parent().expect("marker has a parent"))
        .and_then(|dir| dir.sync_all())
        .map_err(refused)
}

pub(crate) fn check_lifecycle(node: &NodeConfig, config: &ServiceConfig) -> Result<(), CallError> {
    if load(&marker(node, config))?.is_some_and(|cutover| cutover.phase != Phase::Firecracker) {
        return Err(refused("a workspace import is in progress"));
    }
    Ok(())
}

fn change_backend(mut entry: Entry, id: &str, backend: Option<Value>) -> Result<Entry, CallError> {
    let config = entry
        .config
        .as_object_mut()
        .ok_or_else(|| refused("invalid service record"))?;
    config.insert("id".into(), json!(id));
    if let Some(backend) = backend {
        config.insert("backend".into(), backend);
    } else {
        config.remove("backend");
    }
    entry.digest = Digest::of(canonical_json(&entry.config).map_err(refused)?.as_bytes());
    Ok(entry)
}

fn switch(kernel: &Mutex<Kernel>, entry: Entry) -> Result<(), CallError> {
    let id = entry.id.clone();
    let outcomes = kernel
        .lock()
        .map_err(refused)?
        .propose(vec![EntryChange::Put(entry)], now_ms())
        .map_err(refused)?;
    if let Some(why) = crate::handlers::service_apply_failure(&outcomes, &[&id.0]) {
        return Err(refused(why));
    }
    Ok(())
}

pub(crate) fn cutover(
    node: &NodeConfig,
    kernel: &Mutex<Kernel>,
    changer: &StateChanger,
    tenant: &str,
    name: &str,
    phase: &str,
) -> Result<Value, CallError> {
    let writes = kernel.lock().map_err(refused)?.write_gate();
    let _write = writes.lock().map_err(refused)?;
    let (entry, mut config, id, bound_uuid) = {
        let kernel = kernel.lock().map_err(refused)?;
        let (entry, config) = service_entries(kernel.entries())
            .into_iter()
            .find(|(_, config)| {
                config.name == name
                    && config
                        .tenant
                        .as_ref()
                        .is_some_and(|scope| scope.id == tenant)
            })
            .ok_or_else(|| refused("Cloud workspace service not found"))?;
        let id = kernel.service_id(&entry.id, &config);
        let uuid = kernel.service_uuid(&entry.id, &config.instance);
        (entry, config, id, uuid)
    };
    config.id = Some(id.clone());
    if !eligible(&config) || config.creating || config.adopted || config.pool != "incus" {
        return Err(refused(
            "expected a managed Cloud workspace with a Ceph root disk",
        ));
    }
    if phase == "prepare" {
        if config.backend.is_some() {
            return Err(refused("the workspace already uses Firecracker"));
        }
        if configured_storage(node, &config)? != WorkspaceStorage::Rbd {
            return Err(refused(
                "RBD workspace import requires workspaceStorage=rbd",
            ));
        }
    }

    let project = &config.project;
    let instance = &config.instance;
    let path = marker(node, &config);
    let cutover = load(&path)?;
    let (mut source, live) = changer.read_with(project, instance).map_err(refused)?;
    let uuid = source
        .uuid
        .clone()
        .ok_or_else(|| refused("the source VM has no UUID"))?;
    let root = live
        .get("expanded_devices")
        .unwrap_or(&live["devices"])
        .as_object()
        .and_then(|devices| devices.values().find(|device| device["path"] == "/"));
    if source.kind != VM_KIND
        || source.own_config.get(KERNEL_ENTRY_KEY) != Some(&entry.id.0)
        || source.own_config.get(TEMPLATE_KEY) != Some(&config.template)
        || source.own_config.get(ADDRESS_KEY) != Some(&config.ipv4)
        || bound_uuid.as_ref().is_some_and(|bound| *bound != uuid)
        || !root.is_some_and(|root| root["type"] == "disk" && root["pool"] == "incus")
    {
        return Err(refused(
            "the parked instance does not match the workspace record",
        ));
    }
    if cutover
        .as_ref()
        .is_some_and(|cutover| cutover.id != id || cutover.uuid != uuid)
    {
        return Err(refused(
            "the workspace or its source VM has changed since preparation",
        ));
    }

    let source_image = format!("virtual-machine_{project}_{instance}.block");
    let writer = MoveWriter::new(crate::handlers::incus_socket(node, "workspace_import")?);
    let configured_backend = || {
        let backend = select(node, Some(tenant), &config)
            .ok_or_else(|| refused("configure a Firecracker root image for this workspace"))?;
        let ServiceBackend::Firecracker { rootfs, .. } = &backend else {
            return Err(refused("workspace import needs a workspace root image"));
        };
        with(node, &config, |workspace| {
            // Both, before the source is stopped: the boot refuses either one.
            for file in [workspace.kernel, rootfs] {
                let exists = WorkspaceCommand::RootfsExists(file.into());
                let answer = workspace.helper.run(&Command::Workspace(exists))?;
                if answer.trim() != "true" {
                    return Err(LaunchError(format!(
                        "{file} is missing from the Firecracker image folder"
                    )));
                }
            }
            Ok(())
        })?;
        Ok::<_, CallError>(backend)
    };

    match phase {
        "prepare" => {
            configured_backend()?;
            let cutover = match cutover {
                Some(cutover) if cutover.phase == Phase::Copying => cutover,
                Some(_) => return Err(refused("finish rolling back the workspace first")),
                None => {
                    let cutover = Cutover {
                        original: entry,
                        id: id.clone(),
                        ticket: crate::service::fresh_id().map_err(refused)?,
                        uuid,
                        autostart: source
                            .own_config
                            .get("boot.autostart")
                            .cloned()
                            .unwrap_or_default(),
                        phase: Phase::Copying,
                    };
                    save(&path, &cutover)?;
                    cutover
                }
            };
            if !source.is_stopped() {
                source = changer
                    .change(&source, StateAction::Stop)
                    .map_err(refused)?;
            }
            if !source.is_stopped() {
                return Err(refused("the Incus VM is still running"));
            }
            writer
                .disable_autostart(project, instance)
                .map_err(refused)?;
            let parked = changer.read(project, instance).map_err(refused)?;
            check_parked(&parked, &cutover)?;
            Ok(
                json!({"id": id, "source": source_image, "ticket": cutover.ticket,
                "message": "The VM is parked. Run the workspace import helper as the host root operator."}),
            )
        }
        "commit" => {
            let mut cutover =
                cutover.ok_or_else(|| refused("prepare the workspace import first"))?;
            if cutover.phase == Phase::RollingBack {
                return Err(refused("finish rolling back the workspace first"));
            }
            check_parked(&source, &cutover)?;
            if cutover.phase == Phase::Copying {
                let prepared = with(node, &config, |workspace| {
                    workspace
                        .helper
                        .run(&Command::Workspace(WorkspaceCommand::ImportReady(
                            id.clone(),
                        )))
                })?;
                if prepared.trim() != format!("{source_image}@arca-import-{}", cutover.ticket) {
                    return Err(refused("the copied disk does not belong to this import"));
                }
                if config.backend.is_none() {
                    let backend = serde_json::to_value(configured_backend()?).map_err(refused)?;
                    switch(kernel, change_backend(entry, &id, Some(backend))?)?;
                }
                cutover.phase = Phase::Firecracker;
                save(&path, &cutover)?;
            }
            Ok(json!({"id": id, "message": "The Firecracker workspace is ready for Start."}))
        }
        "rollback" => {
            let mut cutover =
                cutover.ok_or_else(|| refused("there is no workspace import to roll back"))?;
            if config.backend.is_some() {
                // Refuse an in-flight start before changing the marker. The node's
                // write gate keeps a new start out until rollback has finished.
                drop(super::start_lock(node, &config)?);
            }
            cutover.phase = Phase::RollingBack;
            save(&path, &cutover)?;
            if config.backend.is_some() {
                stop(node, &config)?;
                switch(
                    kernel,
                    change_backend(entry, &id, cutover.original.config.get("backend").cloned())?,
                )?;
            }
            writer
                .set_autostart(project, instance, &cutover.autostart)
                .map_err(refused)?;
            if !source.is_running() {
                source = changer
                    .change(&source, StateAction::Start)
                    .map_err(refused)?;
            }
            if !source.is_running() {
                return Err(refused("the original VM did not start"));
            }
            fs::remove_file(&path).map_err(refused)?;
            sync_parent(&path)?;
            Ok(json!({"id": id, "message": "The original VM is running."}))
        }
        _ => Err(CallError::Invalid(
            "phase must be prepare, commit or rollback".into(),
        )),
    }
}

fn check_parked(source: &InstanceState, cutover: &Cutover) -> Result<(), CallError> {
    if source.uuid.as_deref() != Some(cutover.uuid.as_str())
        || !source.is_stopped()
        || source.own_config.get("boot.autostart").map(String::as_str) != Some("false")
    {
        return Err(refused(
            "the source VM must be stopped with autostart disabled",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_and_rolling_back_preserve_the_service_record() {
        let id = format!("svc_{}", "a".repeat(32));
        let original = service_entry(
            "service-workspace",
            "arca.service",
            json!({
                "id": id, "ipv4": "192.0.2.8", "labels": {"purpose": "workspace"},
            "secretRefs": {"GITHUB_TOKEN": "reference"},
            "tenant": {"id": "example", "front": "192.0.2.1", "deploy": "deploy"},
                "vm": {"settings": {"reach": "cloud"}}
            }),
        );
        let backend = json!({"type": "firecracker", "rootfs": "workspace.ext4"});
        let imported = change_backend(original.clone(), &id, Some(backend.clone())).unwrap();
        let mut expected = original.config.clone();
        expected["backend"] = backend;
        assert_eq!(imported.config, expected);
        assert_eq!(imported.id, original.id);
        assert_eq!(change_backend(imported, &id, None).unwrap(), original);
    }

    #[test]
    fn guest_start_mounts_imported_ext4_without_formatting() {
        let script = include_str!("../../../../images/firecracker/workspace/workspace");
        let (functions, _) = script.rsplit_once("\ncase ").unwrap();
        let fakes = r#"
            mountpoint() { return 1; }
            blkid() {
                test "$*" = "-p -s TYPE -o value /dev/vdb"
                printf '%s\n' ext4
            }
            wipefs() { exit 91; }
            mkfs.ext4() { exit 92; }
            mount() { test "$*" = "-t ext4 /dev/vdb /data"; }
            mount_data
        "#;
        let status = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("{functions}\n{fakes}"))
            .status()
            .unwrap();
        assert!(status.success());
    }
}
