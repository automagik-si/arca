//! Cold boot uses the same Firecracker API and devices as a runner class.

use std::path::Path;

use arca_fc_agent::Identity;
use arca_runners::firecracker::{cold_boot, helper};
use arca_runners::launcher::LaunchError;

pub(crate) fn boot(root: &Path, id: &str, identity: &Identity) -> Result<(), LaunchError> {
    let args = format!(
        "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule root=/dev/vda ro quiet arca.role=workspace systemd.machine_id={}",
        identity.machine_id
    );
    cold_boot(
        root,
        2,
        4096,
        &args,
        &helper::workspace_tap(id),
        Some(helper::DATA_DISK),
    )
}
