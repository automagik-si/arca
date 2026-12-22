//! What two hosts must share before a paused guest of one can go on at the
//! other. Compared before anything stops.
use crate::v2_core::EARLIEST_UNIX_S;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, time::SystemTime};

/// Certificates carry an absolute deadline, so both clocks must agree.
pub const MAX_CLOCK_SKEW_S: u64 = 30;

/// The CPU's time-stamp counter, as KVM reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tsc {
    pub khz: u32,
    /// KVM can run a guest's counter at another speed than the host's.
    pub scaling: bool,
}

/// Firecracker leaves the counter alone below this difference, which two
/// equal CPUs can show because each kernel measures its own.
const TSC_TOLERANCE_PPM: u64 = 250;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFacts {
    cpu_vendor: String,
    cpu_family: String,
    cpu_model: String,
    cpu_name: String,
    /// Space separated, as the kernel lists them.
    cpu_flags: String,
    /// Major and minor of the running kernel.
    kernel: String,
    firecracker: String,
    /// The kernel keeps time with the CPU's counter. Only then does KVM save
    /// the real time in a snapshot, which steps the guest's clock on load.
    pub tsc_clock: bool,
    tsc: Tsc,
    pub clock_unix_s: u64,
}

impl HostFacts {
    /// `firecracker` is the version the guest runs on, or would run on.
    pub fn read(firecracker: &str, tsc: Tsc) -> Result<Self, String> {
        let text =
            |path: &str| fs::read_to_string(path).map_err(|error| format!("{path}: {error}"));
        Self::parse(
            &text("/proc/cpuinfo")?,
            &text("/proc/sys/kernel/osrelease")?,
            &text("/sys/devices/system/clocksource/clocksource0/current_clocksource")?,
            firecracker,
            tsc,
            unix_now(),
        )
    }

    fn parse(
        cpuinfo: &str,
        release: &str,
        clocksource: &str,
        firecracker: &str,
        tsc: Tsc,
        now: u64,
    ) -> Result<Self, String> {
        let cpu = |key: &str| {
            cpuinfo
                .lines()
                .take_while(|line| !line.trim().is_empty())
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim() == key)
                .map(|(_, value)| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or(format!("this host does not report its CPU's {key}"))
        };
        let kernel: Vec<_> = release.trim().split('.').take(2).collect();
        let firecracker = firecracker.trim().trim_start_matches('v');
        if kernel.len() != 2 || firecracker.is_empty() {
            return Err("cannot read this host's kernel or Firecracker version".into());
        }
        Ok(Self {
            cpu_vendor: cpu("vendor_id")?,
            cpu_family: cpu("cpu family")?,
            cpu_model: cpu("model")?,
            cpu_name: cpu("model name")?,
            cpu_flags: cpu("flags")?,
            kernel: kernel.join("."),
            firecracker: firecracker.into(),
            tsc_clock: clocksource.trim() == "tsc",
            tsc,
            clock_unix_s: now,
        })
    }

    /// Say why a guest paused on `source` cannot continue on this host.
    pub fn accept(&self, source: &Self) -> Result<(), String> {
        let skew = self.clock_unix_s.abs_diff(source.clock_unix_s);
        if source.clock_unix_s < EARLIEST_UNIX_S || skew > MAX_CLOCK_SKEW_S {
            return Err(format!(
                "the clocks of the two hosts differ by {skew} seconds; a move needs them within {MAX_CLOCK_SKEW_S}"
            ));
        }
        if self.firecracker != source.firecracker {
            return Err(format!(
                "the guest runs on Firecracker {} and the target has {}; both hosts need the same version",
                source.firecracker, self.firecracker
            ));
        }
        if self.kernel != source.kernel {
            return Err(format!(
                "the source runs kernel {} and the target {}; both hosts need the same kernel series",
                source.kernel, self.kernel
            ));
        }
        let model = |host: &Self| {
            (
                host.cpu_vendor.clone(),
                host.cpu_family.clone(),
                host.cpu_model.clone(),
            )
        };
        if model(self) != model(source) {
            return Err(format!(
                "a running guest needs the same CPU model on both hosts: the source has {}, the target {}",
                source.cpu_name, self.cpu_name
            ));
        }
        let (here, there) = (u64::from(self.tsc.khz), u64::from(source.tsc.khz));
        if !self.tsc.scaling && here.abs_diff(there) * 1_000_000 > there * TSC_TOLERANCE_PPM {
            return Err(format!(
                "the CPU counters differ, {there} kHz at the source and {here} at the target, and the target's CPU cannot adapt; the guest's clock would run at the wrong speed"
            ));
        }
        let have: BTreeSet<_> = self.cpu_flags.split_whitespace().collect();
        let missing: Vec<_> = source
            .cpu_flags
            .split_whitespace()
            .filter(|flag| !have.contains(flag))
            .take(8)
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "the target's CPU lacks features the guest may use: {}",
                missing.join(", ")
            ));
        }
        Ok(())
    }
}

pub fn unix_now() -> u64 {
    // A clock before 1970 reads as zero, which every check refuses.
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPU: &str = "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 33\nmodel name\t: Example 1\nflags\t\t: fpu sse avx2\n\nprocessor\t: 1\nvendor_id\t: other\n";

    const TSC: Tsc = Tsc {
        khz: 2_000_000,
        scaling: false,
    };

    fn facts(cpu: &str, release: &str, firecracker: &str, now: u64) -> HostFacts {
        HostFacts::parse(cpu, release, "tsc\n", firecracker, TSC, now).unwrap()
    }

    #[test]
    fn a_guest_only_moves_between_like_hosts() {
        let now = EARLIEST_UNIX_S + 1000;
        let here = facts(CPU, "6.12.122+deb13-amd64\n", "v1.18.0", now);
        let more = CPU.replace("avx2", "avx2 avx512f");
        for same in [
            here.clone(),
            facts(CPU, "6.12.9", "1.18.0", now + MAX_CLOCK_SKEW_S),
        ] {
            here.accept(&same).unwrap();
        }
        // More features on the target are fine, fewer are not.
        facts(&more, "6.12.1", "1.18.0", now).accept(&here).unwrap();
        for (source, why) in [
            (facts(&more, "6.12.1", "1.18.0", now), "avx512f"),
            (facts(CPU, "6.13.1", "1.18.0", now), "kernel 6.13"),
            (facts(CPU, "6.12.1", "1.17.0", now), "Firecracker 1.17.0"),
            (
                facts(&CPU.replace(": 33", ": 34"), "6.12.1", "1.18.0", now),
                "same CPU model",
            ),
            (
                facts(CPU, "6.12.1", "1.18.0", now + MAX_CLOCK_SKEW_S + 1),
                "clocks",
            ),
            (facts(CPU, "6.12.1", "1.18.0", 0), "clocks"),
        ] {
            let error = here.accept(&source).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        let parse = |cpu, release, clock| HostFacts::parse(cpu, release, clock, "1.18.0", TSC, now);
        assert!(parse("processor : 0\n", "6.12.1", "tsc").is_err());
        assert!(parse(CPU, "6", "tsc").is_err());
        // A host in a VM keeps time another way. Its guests move all the same.
        let nested = parse(CPU, "6.12.1", "kvm-clock\n").unwrap();
        assert!(here.tsc_clock && !nested.tsc_clock);
        here.accept(&nested).unwrap();
    }

    #[test]
    fn a_counter_of_another_speed_needs_a_cpu_that_adapts() {
        let with = |khz, scaling| HostFacts {
            tsc: Tsc { khz, scaling },
            ..facts(CPU, "6.12.1", "1.18.0", EARLIEST_UNIX_S)
        };
        let source = with(2_000_000, false);
        // Each kernel measures its own counter, so equal CPUs differ a little.
        for near in [1_999_500, 2_000_500] {
            with(near, false).accept(&source).unwrap();
        }
        for far in [1_999_499, 2_000_501, 3_000_000] {
            let error = with(far, false).accept(&source).unwrap_err();
            assert!(
                error.contains(&format!("and {far} at the target")),
                "{error}"
            );
            with(far, true).accept(&source).unwrap();
        }
    }
}
