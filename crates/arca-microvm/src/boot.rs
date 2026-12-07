//! Cold boot uses the same Firecracker API and devices as a runner class.

use std::path::Path;

use arca_fc_agent::Identity;
use arca_runners::firecracker::helper;
use arca_runners::launcher::LaunchError;

use crate::snapshot::{FirecrackerApi, UnixFirecracker, boot_vm};

const BOOT_ARGS: &str =
    "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule root=/dev/vda ro quiet arca.role=workspace";
const VCPU: u32 = 2;
const MEM_MIB: u64 = 4096;

pub(crate) fn template_boot_args() -> String {
    format!("{BOOT_ARGS} arca.snapshot=template")
}

pub(crate) fn boot(root: &Path, id: &str, identity: &Identity) -> Result<(), LaunchError> {
    boot_with(&UnixFirecracker, root, id, identity)
}

pub(crate) fn boot_with(
    vm: &dyn FirecrackerApi,
    root: &Path,
    id: &str,
    identity: &Identity,
) -> Result<(), LaunchError> {
    let args = format!("{BOOT_ARGS} systemd.machine_id={}", identity.machine_id);
    boot_vm(vm, root, VCPU, MEM_MIB, &args, &helper::workspace_tap(id))
}

pub(crate) fn boot_template(
    vm: &dyn FirecrackerApi,
    root: &Path,
    vcpu: u32,
    mem_mib: u64,
    tap: &str,
) -> Result<(), LaunchError> {
    boot_vm(vm, root, vcpu, mem_mib, &template_boot_args(), tap)
}
