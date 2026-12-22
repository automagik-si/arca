//! Arca's host sampler. It reads the node's procfs and sysfs trees when its Incus is the local daemon, and asks Incus for the
//! host totals of a remote machine, the storage pools its allow-filter admits, and the instances per project with GET requests
//! only. Each sample is served in the `node_metrics` shape, and no sample carries a renter gate. [`Readings`] keeps what Incus
//! answered at the latest sample, with a `None` for each read that failed, the newest latency probe round, and the incus-osd
//! update and Secure Boot reading.

pub mod cgroup;
pub mod gpu;
mod incus;
mod mode;
mod native_command;
mod osd;
pub mod power;
pub use osd::rfc3339_ms;
pub mod probe;
mod procfs;
pub use procfs::{
    CpuReading, CpuTotals, read_cpu, read_load, read_memory, read_psi, read_uptime_ms,
};
mod sample;
pub mod smart;
pub mod sysupdate;
pub mod usage;

pub use cgroup::{CgroupReplicaReading, CpuStat, MissingReason, Signal, read_replica_with};
pub use gpu::{
    FakeNvidia, GpuCard, GpuCardSample, GpuInventory, GpuOwner, GpuProcess, GpuSection,
    GpuTelemetry, GpuUse, INVENTORY_REASON, InstanceKey, NO_READING_YET, NOT_MEASURABLE,
    NVIDIA_BUSY_REASON, NVIDIA_FAILED, NVIDIA_MAX_OUTPUT, NVIDIA_MISSING, NVIDIA_TIMEOUT,
    NVIDIA_TIMEOUT_REASON, Nvidia, NvidiaError, NvidiaProcess, NvidiaReading, NvidiaSmi, attribute,
    cards_of, mean_gpu, normalize_pci, parse_processes, parse_readings, read_inventory,
};
pub use incus::{
    ANSWERED_AN_ERROR, BUDGET_SPENT, InstanceKind, InstanceReading, NO_FIGURES, NOT_ANSWERED,
    STATE_BUDGET, STATE_DEADLINE, state_path,
};
pub use mode::{
    HostMode, HostModeChoice, MODE_PROBE_TIMEOUT, ModeRetry, choose_host_mode,
    choose_host_mode_within,
};
pub use osd::{
    BAKE_FAILURE_KINDS, OS_PATH, OsUpdate, OsdReading, UPDATE_PATH, UpdateBake, UpdateMemory,
    UpdateTrust, plain_version, update_state,
};
pub use power::{
    ChipPower, ChipSensor, CpuPower, GpuCardPower, GpuPower, NO_CPU_COUNTER, NO_GPU_COUNTER,
    NOT_INCLUDED, PackagePower, Power,
};
pub use probe::ProbeTarget;
pub use sample::{
    Cpu, DEFAULT_MINUTES, HostSample, LatencyReading, Load, MODE_PROBE_EVERY_MS, Memory,
    MonotonicClock, Network, NicCounters, NotRead, PROVISIONAL_WINDOW_MS, Pool, ProjectCount, Psi,
    REMOTE_HOST_REASON, RESOURCES_REASON, Readings, Sampler, SamplerConfig, mean, metrics_row,
    node_metrics,
};
pub use smart::{DriveReading, DrivesReading};
pub use usage::{INSTANCE_CPU_MAX, InstanceCpu, InstanceThreads};
