/// The guest script, written into each machine before its runner starts.
pub const GUEST_SCRIPT: &str = include_str!("../guest/arca-job.sh");
/// Where the guest script is written.
pub const GUEST_SCRIPT_PATH: &str = "/usr/local/sbin/arca-job";
