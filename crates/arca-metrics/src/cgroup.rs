//! One replica's host cgroup v2 readings: memory pressure, its working set against its memory limit, and CPU throttling.
//!
//! Every figure comes from the host's own cgroup files of the replica (an Incus container's payload cgroup or a
//! Firecracker jail's), never from anything the guest or its engine says. A figure that cannot be read or does not parse
//! is missing with its reason, never filled in:
//!
//! - `memory.pressure`, `some` line, `avg10`: read through the parser of the host-wide `/proc/pressure` files
//!   ([`crate::procfs`]), since the line format is the same. A value outside `0.0..=100.0` is malformed.
//! - The working-set ratio: `memory.current` less `memory.stat`'s `inactive_file`, over `memory.max`. A `memory.max` of
//!   `max` (or 0) has no bound to measure against, and the ratio is missing as unbounded rather than divided by nothing.
//! - The throttled ratio: `cpu.stat`'s `nr_throttled` over `nr_periods`, counted since the cgroup was made. No period
//!   and no throttle reads 0.
//!
//! Each file is opened read-only without following a link, must be a regular file, and is read up to [`READ_CAP`] bytes;
//! a longer one is refused whole.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::procfs::avg10;

/// The most bytes read from one cgroup file. A file that holds more is refused, never cut.
pub const READ_CAP: u64 = 64 * 1024;

/// `O_NOFOLLOW` on Linux. Its value differs between architectures, so it is chosen per architecture.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const NOFOLLOW: i32 = 0o400_000;
#[cfg(not(target_os = "linux"))]
const NOFOLLOW: i32 = 0;

/// `O_NONBLOCK`: a FIFO planted in place of a cgroup file is opened without waiting for a writer, then refused as not a
/// regular file.
#[cfg(target_os = "linux")]
const NONBLOCK: i32 = 0o4000;
#[cfg(not(target_os = "linux"))]
const NONBLOCK: i32 = 0;

/// Why a signal is missing. A missing signal never stands for a value: a reader treats it as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingReason {
    /// The file or the cgroup could not be read: absent, a link, not a regular file, too long, or an I/O error.
    Unreadable,
    /// `memory.max` is `max` or 0, so there is no limit to measure the working set against.
    UnboundedMemoryMax,
    /// The file was read but does not hold what the kernel writes there.
    Malformed,
    /// The reading is older than the staleness bound.
    Stale,
    /// No source the host can check exists for this signal.
    NoTrustedSource,
    /// The host verifies the replica cannot hold the thing this signal measures.
    NotKvCapable,
    /// The replica is not running, so it serves nothing.
    NotRunning,
}

impl MissingReason {
    /// The reason as the API spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::UnboundedMemoryMax => "unbounded_memory_max",
            Self::Malformed => "malformed",
            Self::Stale => "stale",
            Self::NoTrustedSource => "no_trusted_source",
            Self::NotKvCapable => "not_kv_capable",
            Self::NotRunning => "not_running",
        }
    }
}

/// A signal's value, or why it is missing.
pub type Signal<T> = Result<T, MissingReason>;

/// The CPU counters of `cpu.stat` the throttled ratio is made from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStat {
    pub usage_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

impl CpuStat {
    /// The share of enforcement periods in which the cgroup was throttled. No period and no throttle is 0; a throttle
    /// count above the period count cannot be the kernel's and is malformed.
    pub fn throttled_ratio(&self) -> Signal<f64> {
        if self.nr_throttled > self.nr_periods {
            return Err(MissingReason::Malformed);
        }
        if self.nr_periods == 0 {
            return Ok(0.0);
        }
        Ok(self.nr_throttled as f64 / self.nr_periods as f64)
    }
}

/// One read of a replica's cgroup, at `measured_at_ms` (milliseconds since the Unix epoch, from the caller's clock).
#[derive(Debug, Clone, PartialEq)]
pub struct CgroupReplicaReading {
    pub measured_at_ms: u64,
    /// `memory.pressure`, `some avg10`, in percent of wall time.
    pub memory_psi_some_avg10: Signal<f64>,
    /// The working set over `memory.max`.
    pub rss_watermark_ratio: Signal<f64>,
    /// `cpu.stat`'s counters.
    pub cpu_stat: Signal<CpuStat>,
    /// `nr_throttled` over `nr_periods`.
    pub cpu_throttled_ratio: Signal<f64>,
}

impl CgroupReplicaReading {
    /// A reading with every signal missing for one reason.
    pub fn missing(measured_at_ms: u64, reason: MissingReason) -> Self {
        Self {
            measured_at_ms,
            memory_psi_some_avg10: Err(reason),
            rss_watermark_ratio: Err(reason),
            cpu_stat: Err(reason),
            cpu_throttled_ratio: Err(reason),
        }
    }

    /// Whether the reading is older than `max_age_ms` at `now_ms`. A reading stamped after `now_ms` has no age that can be
    /// trusted and counts as stale too.
    pub fn is_stale(&self, now_ms: u64, max_age_ms: u64) -> bool {
        now_ms < self.measured_at_ms || now_ms - self.measured_at_ms > max_age_ms
    }

    /// The reading as it may be used at `now_ms`: unchanged while fresh, and with every figure dropped as stale once it
    /// is older than `max_age_ms`.
    pub fn at(self, now_ms: u64, max_age_ms: u64) -> Self {
        if self.is_stale(now_ms, max_age_ms) {
            Self::missing(self.measured_at_ms, MissingReason::Stale)
        } else {
            self
        }
    }
}

/// Reads the replica cgroup at `dir`, a directory of the host's cgroup v2 tree, stamped `measured_at_ms`. A `dir` that
/// is not a directory (absent, or a link) gives every signal missing as unreadable.
pub fn read_replica(dir: &Path, measured_at_ms: u64) -> CgroupReplicaReading {
    if !std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        return CgroupReplicaReading::missing(measured_at_ms, MissingReason::Unreadable);
    }
    let cpu_stat = read_bounded(&dir.join("cpu.stat")).and_then(|text| parse_cpu_stat(&text));
    CgroupReplicaReading {
        measured_at_ms,
        memory_psi_some_avg10: read_bounded(&dir.join("memory.pressure"))
            .and_then(|text| memory_psi_some_avg10(&text)),
        rss_watermark_ratio: rss_watermark_ratio(dir),
        cpu_throttled_ratio: cpu_stat.and_then(|stat| stat.throttled_ratio()),
        cpu_stat,
    }
}

/// `some avg10` of a `memory.pressure` text, a finite percentage in `0.0..=100.0`.
pub fn memory_psi_some_avg10(text: &str) -> Signal<f64> {
    avg10(text, "some")
        .filter(|value| (0.0..=100.0).contains(value))
        .ok_or(MissingReason::Malformed)
}

/// The working set over the limit, from the cgroup directory's three memory files.
fn rss_watermark_ratio(dir: &Path) -> Signal<f64> {
    let max = read_bounded(&dir.join("memory.max")).and_then(|text| parse_memory_max(&text))?;
    let current = read_bounded(&dir.join("memory.current")).and_then(|text| parse_u64(&text))?;
    let stat = read_bounded(&dir.join("memory.stat"))?;
    let inactive_file = stat_value(&stat, "inactive_file")?;
    working_set_ratio(current, inactive_file, max)
}

/// `current` less `inactive_file`, over `max`. A `max` of 0 is no bound.
pub fn working_set_ratio(current: u64, inactive_file: u64, max: u64) -> Signal<f64> {
    if max == 0 {
        return Err(MissingReason::UnboundedMemoryMax);
    }
    Ok(current.saturating_sub(inactive_file) as f64 / max as f64)
}

/// `memory.max`: a byte count, or `max` for no limit. 0 is no limit to measure against either.
pub fn parse_memory_max(text: &str) -> Signal<u64> {
    match text.trim() {
        "max" => Err(MissingReason::UnboundedMemoryMax),
        value => match parse_u64(value)? {
            0 => Err(MissingReason::UnboundedMemoryMax),
            max => Ok(max),
        },
    }
}

/// `cpu.stat`'s four counters. A missing or unparsable one is malformed.
pub fn parse_cpu_stat(text: &str) -> Signal<CpuStat> {
    Ok(CpuStat {
        usage_usec: stat_value(text, "usage_usec")?,
        nr_periods: stat_value(text, "nr_periods")?,
        nr_throttled: stat_value(text, "nr_throttled")?,
        throttled_usec: stat_value(text, "throttled_usec")?,
    })
}

/// The value of the `key value` line of a flat-keyed cgroup file (`memory.stat`, `cpu.stat`). A key on two lines is
/// malformed, as is a line with more than one value.
fn stat_value(text: &str, key: &str) -> Signal<u64> {
    let mut found = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(key) {
            continue;
        }
        let value = fields.next().ok_or(MissingReason::Malformed)?;
        if fields.next().is_some() || found.is_some() {
            return Err(MissingReason::Malformed);
        }
        found = Some(parse_u64(value)?);
    }
    found.ok_or(MissingReason::Malformed)
}

fn parse_u64(text: &str) -> Signal<u64> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MissingReason::Malformed);
    }
    text.parse::<u64>().map_err(|_| MissingReason::Malformed)
}

/// The text of one cgroup file: opened read-only without following a link, a regular file on the open handle, at most
/// [`READ_CAP`] bytes of UTF-8.
pub fn read_bounded(path: &Path) -> Signal<String> {
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)
        .map_err(|_| MissingReason::Unreadable)?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(MissingReason::Unreadable);
    }
    let mut bytes = Vec::new();
    file.take(READ_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| MissingReason::Unreadable)?;
    if bytes.len() as u64 > READ_CAP {
        return Err(MissingReason::Unreadable);
    }
    String::from_utf8(bytes).map_err(|_| MissingReason::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("arca-cgroup-{name}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&dir).expect("scratch");
            Self(dir)
        }

        fn write(&self, file: &str, text: &str) {
            fs::write(self.0.join(file), text).expect("fixture");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const PRESSURE: &str = "some avg10=1.50 avg60=0.75 avg300=0.10 total=123456\n\
                            full avg10=0.25 avg60=0.10 avg300=0.00 total=2345\n";
    const MEMORY_STAT: &str =
        "anon 104857600\nfile 52428800\nactive_file 20971520\ninactive_file 31457280\n";
    const CPU_STAT: &str = "usage_usec 9000000\nuser_usec 6000000\nsystem_usec 3000000\nnr_periods 200\n\
                            nr_throttled 50\nthrottled_usec 400000\n";

    fn replica(name: &str) -> Scratch {
        let scratch = Scratch::new(name);
        scratch.write("memory.pressure", PRESSURE);
        scratch.write("memory.current", "157286400\n");
        scratch.write("memory.stat", MEMORY_STAT);
        scratch.write("memory.max", "268435456\n");
        scratch.write("cpu.stat", CPU_STAT);
        scratch
    }

    #[test]
    fn the_flag_is_the_platforms_o_nofollow() {
        assert_eq!(NOFOLLOW, rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        assert_eq!(NONBLOCK, rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }

    #[test]
    fn a_full_fixture_reads_every_signal() {
        let scratch = replica("full");
        let reading = read_replica(&scratch.0, 1_000);
        assert_eq!(reading.measured_at_ms, 1_000);
        assert_eq!(reading.memory_psi_some_avg10, Ok(1.5));
        // (157286400 - 31457280) / 268435456 = 0.46875
        assert_eq!(reading.rss_watermark_ratio, Ok(0.46875));
        assert_eq!(
            reading.cpu_stat,
            Ok(CpuStat {
                usage_usec: 9_000_000,
                nr_periods: 200,
                nr_throttled: 50,
                throttled_usec: 400_000,
            })
        );
        assert_eq!(reading.cpu_throttled_ratio, Ok(0.25));
    }

    #[test]
    fn psi_goes_through_the_shared_avg10_parser() {
        assert_eq!(memory_psi_some_avg10(PRESSURE), Ok(1.5));
        assert_eq!(
            memory_psi_some_avg10("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
            Ok(0.0)
        );
        assert_eq!(
            memory_psi_some_avg10("some avg10=100.00 avg60=0 avg300=0 total=0\n"),
            Ok(100.0)
        );
        // Only a `full` line: the `some` line is missing.
        assert_eq!(
            memory_psi_some_avg10("full avg10=1.00 avg60=0 avg300=0 total=0\n"),
            Err(MissingReason::Malformed)
        );
        assert_eq!(memory_psi_some_avg10(""), Err(MissingReason::Malformed));
        assert_eq!(
            memory_psi_some_avg10("some avg60=1.00 avg300=0 total=0\n"),
            Err(MissingReason::Malformed)
        );
        for bad in ["NaN", "nan", "inf", "-inf", "100.01", "-0.5", "1e400", "x"] {
            assert_eq!(
                memory_psi_some_avg10(&format!("some avg10={bad} avg60=0 avg300=0 total=0\n")),
                Err(MissingReason::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_working_set_ratio_subtracts_inactive_file_and_never_divides_by_nothing() {
        assert_eq!(working_set_ratio(300, 100, 400), Ok(0.5));
        // More inactive file than current (a racing read): the working set is 0, never negative.
        assert_eq!(working_set_ratio(100, 300, 400), Ok(0.0));
        assert_eq!(
            working_set_ratio(100, 0, 0),
            Err(MissingReason::UnboundedMemoryMax)
        );
        assert_eq!(
            parse_memory_max("max\n"),
            Err(MissingReason::UnboundedMemoryMax)
        );
        assert_eq!(
            parse_memory_max("0\n"),
            Err(MissingReason::UnboundedMemoryMax)
        );
        assert_eq!(parse_memory_max("1024\n"), Ok(1024));
        assert_eq!(parse_memory_max("-1\n"), Err(MissingReason::Malformed));
        assert_eq!(parse_memory_max(""), Err(MissingReason::Malformed));

        let scratch = replica("unbounded");
        scratch.write("memory.max", "max\n");
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::UnboundedMemoryMax)
        );
        scratch.write("memory.max", "0\n");
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::UnboundedMemoryMax)
        );
    }

    #[test]
    fn a_missing_or_doubled_inactive_file_is_malformed() {
        let scratch = replica("inactive");
        scratch.write("memory.stat", "anon 1\nfile 2\nactive_file 3\n");
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::Malformed)
        );
        scratch.write("memory.stat", "inactive_file 1\ninactive_file 2\n");
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::Malformed)
        );
        scratch.write("memory.stat", "inactive_file -1\n");
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::Malformed)
        );
        fs::remove_file(scratch.0.join("memory.stat")).unwrap();
        assert_eq!(
            read_replica(&scratch.0, 0).rss_watermark_ratio,
            Err(MissingReason::Unreadable)
        );
    }

    #[test]
    fn a_symlinked_file_or_directory_is_refused() {
        let scratch = replica("links");
        let elsewhere = Scratch::new("links-target");
        elsewhere.write("memory.pressure", PRESSURE);
        fs::remove_file(scratch.0.join("memory.pressure")).unwrap();
        std::os::unix::fs::symlink(
            elsewhere.0.join("memory.pressure"),
            scratch.0.join("memory.pressure"),
        )
        .unwrap();
        assert_eq!(
            read_bounded(&scratch.0.join("memory.pressure")),
            Err(MissingReason::Unreadable)
        );
        let reading = read_replica(&scratch.0, 0);
        assert_eq!(
            reading.memory_psi_some_avg10,
            Err(MissingReason::Unreadable)
        );
        assert_eq!(reading.cpu_throttled_ratio, Ok(0.25));

        let linked_dir = elsewhere.0.join("linked-replica");
        std::os::unix::fs::symlink(&scratch.0, &linked_dir).unwrap();
        assert_eq!(
            read_replica(&linked_dir, 7),
            CgroupReplicaReading::missing(7, MissingReason::Unreadable)
        );
        assert_eq!(
            read_replica(&scratch.0.join("absent"), 7),
            CgroupReplicaReading::missing(7, MissingReason::Unreadable)
        );
    }

    #[test]
    fn a_file_over_the_cap_or_not_regular_is_refused() {
        let scratch = replica("cap");
        scratch.write(
            "memory.pressure",
            &format!(
                "{PRESSURE}{}",
                "x".repeat(usize::try_from(READ_CAP).unwrap())
            ),
        );
        assert_eq!(
            read_replica(&scratch.0, 0).memory_psi_some_avg10,
            Err(MissingReason::Unreadable)
        );
        fs::remove_file(scratch.0.join("cpu.stat")).unwrap();
        fs::create_dir(scratch.0.join("cpu.stat")).unwrap();
        assert_eq!(
            read_replica(&scratch.0, 0).cpu_throttled_ratio,
            Err(MissingReason::Unreadable)
        );
        scratch.write(
            "memory.current",
            &"1".repeat(usize::try_from(READ_CAP).unwrap()),
        );
        assert_eq!(
            read_bounded(&scratch.0.join("memory.current")).map(|text| text.len() as u64),
            Ok(READ_CAP)
        );
    }

    #[test]
    fn cpu_throttling_is_throttled_periods_over_periods() {
        let stat = |periods: u64, throttled: u64| CpuStat {
            usage_usec: 1,
            nr_periods: periods,
            nr_throttled: throttled,
            throttled_usec: 0,
        };
        assert_eq!(stat(200, 50).throttled_ratio(), Ok(0.25));
        assert_eq!(stat(10, 10).throttled_ratio(), Ok(1.0));
        assert_eq!(stat(0, 0).throttled_ratio(), Ok(0.0));
        assert_eq!(stat(0, 1).throttled_ratio(), Err(MissingReason::Malformed));
        assert_eq!(stat(5, 6).throttled_ratio(), Err(MissingReason::Malformed));

        let zero = "usage_usec 10\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\n";
        assert_eq!(parse_cpu_stat(zero).unwrap().throttled_ratio(), Ok(0.0));
        // A cgroup without the cpu controller has only the usage lines.
        assert_eq!(
            parse_cpu_stat("usage_usec 10\nuser_usec 5\nsystem_usec 5\n"),
            Err(MissingReason::Malformed)
        );
        assert_eq!(
            parse_cpu_stat("usage_usec 10\nnr_periods x\nnr_throttled 0\nthrottled_usec 0\n"),
            Err(MissingReason::Malformed)
        );
        assert_eq!(
            parse_cpu_stat("usage_usec 10\nnr_periods 1 2\nnr_throttled 0\nthrottled_usec 0\n"),
            Err(MissingReason::Malformed)
        );
        let scratch = replica("cpu-malformed");
        scratch.write("cpu.stat", "garbage\n");
        let reading = read_replica(&scratch.0, 0);
        assert_eq!(reading.cpu_stat, Err(MissingReason::Malformed));
        assert_eq!(reading.cpu_throttled_ratio, Err(MissingReason::Malformed));
    }

    #[test]
    fn a_reading_older_than_the_bound_is_dropped_as_stale() {
        let scratch = replica("stale");
        let reading = read_replica(&scratch.0, 10_000);
        assert_eq!(reading.clone().at(25_000, 15_000), reading);
        let stale = reading.clone().at(25_001, 15_000);
        assert_eq!(
            stale,
            CgroupReplicaReading::missing(10_000, MissingReason::Stale)
        );
        // A reading stamped in the future has no age to trust.
        assert!(reading.is_stale(9_999, 15_000));
        assert_eq!(MissingReason::Stale.as_str(), "stale");
    }
}
