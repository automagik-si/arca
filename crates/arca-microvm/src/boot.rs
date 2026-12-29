//! Cold boot uses the same Firecracker API and devices as a runner class.

use std::net::Ipv4Addr;
use std::path::Path;

use arca_fc_agent::Identity;
use arca_mvm_engine::LaunchError;
use arca_mvm_engine::helper;
use serde_json::json;

use crate::snapshot::{FirecrackerApi, UnixFirecracker, boot_vm};

/// Common kernel command line for workspace cold boots and snapshot templates.
///
/// The shared Firecracker kernel enables `CONFIG_BLK_DEV_WRITE_MOUNTED=y` for disposable CI runners,
/// so persistent workspaces explicitly pass `bdev_allow_write_mounted=0` to preserve strict write
/// protection on mounted block devices such as the durable `/dev/vdb` data volume.
const BOOT_ARGS: &str = "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux \
    i8042.dumbkbd root=/dev/vda ro quiet bdev_allow_write_mounted=0 arca.role=workspace";
/// A guest that can move to another host reads time from KVM's clock, which a move steps over its pause.
/// With a real host's CPU Linux would choose the CPU's own counter, and that stands still meanwhile.
pub(crate) const MOVABLE_CLOCK: &str = "clocksource=kvm-clock";
const VCPU: u32 = 2;
const MEM_MIB: u64 = 4096;

pub(crate) fn template_boot_args() -> String {
    format!("{BOOT_ARGS} arca.snapshot=template")
}

/// Boot an imported machine from its whole disk.
pub(crate) fn boot_imported(
    root: &Path,
    vcpu: u32,
    mib: u64,
    address: Ipv4Addr,
    tap: &str,
    movable: bool,
) -> Result<(), LaunchError> {
    boot_imported_with(&UnixFirecracker, root, vcpu, mib, address, tap, movable)
}

fn boot_imported_with(
    vm: &impl FirecrackerApi,
    root: &Path,
    vcpu: u32,
    mib: u64,
    address: Ipv4Addr,
    tap: &str,
    movable: bool,
) -> Result<(), LaunchError> {
    let mut args = format!(
        "console=ttyS0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw bdev_allow_write_mounted=0 ip={address}:::255.255.255.255::eth0:off"
    );
    if movable {
        args = format!("{args} {MOVABLE_CLOCK}");
    }
    vm.wait(root)?;
    arca_mvm_engine::cold_boot_with(vcpu, mib, &args, tap, None, |path, mut body| {
        if movable && path == "/machine-config" {
            body["track_dirty_pages"] = json!(true);
        }
        vm.call(root, "PUT", path, body)
    })
}

pub(crate) fn boot(
    root: &Path,
    id: &str,
    identity: &Identity,
    movable: bool,
) -> Result<(), LaunchError> {
    boot_with(&UnixFirecracker, root, id, identity, movable)
}

pub(crate) fn boot_with(
    vm: &dyn FirecrackerApi,
    root: &Path,
    id: &str,
    identity: &Identity,
    movable: bool,
) -> Result<(), LaunchError> {
    let mut args = format!("{BOOT_ARGS} systemd.machine_id={}", identity.machine_id);
    if movable {
        args = format!("{args} {MOVABLE_CLOCK}");
    }
    boot_vm(
        vm,
        root,
        VCPU,
        MEM_MIB,
        &args,
        &helper::workspace_tap(id),
        movable,
    )
}

pub(crate) fn boot_template(
    vm: &dyn FirecrackerApi,
    root: &Path,
    vcpu: u32,
    mem_mib: u64,
    tap: &str,
) -> Result<(), LaunchError> {
    boot_vm(vm, root, vcpu, mem_mib, &template_boot_args(), tap, false)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use arca_fc_agent::Identity;
    use serde_json::Value;

    use super::*;

    #[derive(Default)]
    struct RecordingFirecracker {
        calls: Mutex<Vec<(String, String, Value)>>,
    }

    impl RecordingFirecracker {
        fn boot_args(&self) -> String {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .find(|(method, path, _)| method == "PUT" && path == "/boot-source")
                .and_then(|(_, _, body)| body["boot_args"].as_str())
                .expect("a /boot-source call with boot_args")
                .to_owned()
        }
    }

    impl FirecrackerApi for RecordingFirecracker {
        fn wait(&self, _root: &Path) -> Result<(), LaunchError> {
            Ok(())
        }

        fn call(
            &self,
            _root: &Path,
            method: &str,
            path: &str,
            body: Value,
        ) -> Result<(), LaunchError> {
            self.calls
                .lock()
                .unwrap()
                .push((method.into(), path.into(), body));
            Ok(())
        }
    }

    fn test_identity() -> Identity {
        Identity {
            hostname: "workspace".into(),
            machine_id: "1".repeat(32),
            seed: "2".repeat(128),
            unix_ms: 1,
            address: "192.0.2.10/32".into(),
            gateway: "192.0.2.1".into(),
            dns: vec!["192.0.2.53".into()],
        }
    }

    #[test]
    fn cold_boot_passes_bdev_allow_write_mounted_zero() {
        let vm = RecordingFirecracker::default();
        let identity = test_identity();
        boot_with(&vm, Path::new("/jail/root"), "ws-1", &identity, true).unwrap();
        assert_eq!(vm.calls.lock().unwrap()[0].2["track_dirty_pages"], true);

        let args = vm.boot_args();
        let words: Vec<&str> = args.split_whitespace().collect();
        assert!(
            words.contains(&"bdev_allow_write_mounted=0"),
            "missing bdev_allow_write_mounted=0: {args}"
        );
        assert!(words.contains(&"arca.role=workspace"), "{args}");
        assert!(
            words.contains(&format!("systemd.machine_id={}", identity.machine_id).as_str()),
            "{args}"
        );
        assert!(!words.contains(&"arca.snapshot=template"), "{args}");
        // On a real host the guest would pick the CPU's counter, which stands still while a move pauses it.
        assert!(words.contains(&"clocksource=kvm-clock"), "{args}");
    }

    /// What the released version sends, word for word. A move that nobody asked for changes no boot.
    #[test]
    fn a_machine_that_need_not_move_while_it_runs_boots_as_before() {
        let vm = RecordingFirecracker::default();
        let root = Path::new("/jail/root");
        let address = Ipv4Addr::new(192, 0, 2, 10);
        boot_imported_with(&vm, root, 4, 2048, address, "tap0", false).unwrap();
        let calls = vm.calls.lock().unwrap().clone();
        let (path, config) = (&calls[0].1, &calls[0].2);
        assert_eq!(path, "/machine-config");
        assert_eq!(
            *config,
            json!({"vcpu_count": 4, "mem_size_mib": 2048, "smt": false})
        );
        assert_eq!(
            vm.boot_args(),
            "console=ttyS0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw bdev_allow_write_mounted=0 ip=192.0.2.10:::255.255.255.255::eth0:off"
        );
        let movable_imported = RecordingFirecracker::default();
        boot_imported_with(&movable_imported, root, 4, 2048, address, "tap0", true).unwrap();
        let movable_calls = movable_imported.calls.lock().unwrap().clone();
        assert_eq!(movable_calls[0].2["track_dirty_pages"], true);
        assert_eq!(
            movable_imported.boot_args(),
            "console=ttyS0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw bdev_allow_write_mounted=0 ip=192.0.2.10:::255.255.255.255::eth0:off clocksource=kvm-clock"
        );
        for movable in [false, true] {
            let vm = RecordingFirecracker::default();
            boot_with(&vm, root, "ws-1", &test_identity(), movable).unwrap();
            let calls = vm.calls.lock().unwrap().clone();
            assert_eq!(calls[0].2.get("track_dirty_pages").is_some(), movable);
            assert!(
                vm.boot_args()
                    .contains("i8042.noaux i8042.nomux i8042.dumbkbd")
            );
            assert_eq!(vm.boot_args().contains("clocksource=kvm-clock"), movable);
        }
    }

    #[test]
    fn template_boot_passes_bdev_allow_write_mounted_zero() {
        let vm = RecordingFirecracker::default();
        boot_template(&vm, Path::new("/jail/root"), 2, 4096, "fcwgtemplate").unwrap();

        let args = vm.boot_args();
        assert_eq!(args, template_boot_args());
        let words: Vec<&str> = args.split_whitespace().collect();
        assert!(
            words.contains(&"bdev_allow_write_mounted=0"),
            "missing bdev_allow_write_mounted=0: {args}"
        );
        assert!(words.contains(&"arca.role=workspace"), "{args}");
        assert!(words.contains(&"arca.snapshot=template"), "{args}");
    }
}
