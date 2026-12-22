//! What a runner pool may offer: one pure function over the pool's budget, the host as last read and the machines held.
//!
//! No clock, no lock and no I/O: the caller reads the host, counts its machines and passes them in. Sizes are MiB, and
//! every subtraction stops at 0.
//!
//! The room for new machines is the smaller of what the pool's budget has left and, with an [`Elastic`] block, what the
//! host has left after its reserves. Host memory counts what held machines are still owed: a restored machine starts
//! almost empty and grows, so the available memory alone promises memory that is already taken.
//!
//! Every class with no machine is kept one slot, the largest first, and while one of them waits for machines to end no
//! class grows, so small jobs cannot starve a large one. The cost of this design: an idle class holds back at most one
//! of its slots.

use std::cmp::Reverse;

use serde::{Deserialize, Deserializer};

const GIB: u64 = 1024;
/// How long the pressure must stay below the limit before a closed [`Gate`] opens.
const GATE_OPENS_AFTER_MS: u64 = 30_000;

/// What keeps a class from one more runner. The alert and the log name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Limit {
    Snapshot,
    ClassMax,
    BudgetCpu,
    BudgetMemory,
    HostCpu,
    HostMemory,
    HostDisk,
    Pressure,
    Unreadable,
    Draining,
    /// Room is kept for another class that has no runner.
    OtherClass,
    /// The class waits after a failure. Set by the caller, never by `shares`.
    Backoff,
}

impl Limit {
    /// The limit's name in alerts and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot-not-ready",
            Self::ClassMax => "class-max",
            Self::BudgetCpu => "budget-cpu",
            Self::BudgetMemory => "budget-memory",
            Self::HostCpu => "host-cpu",
            Self::HostMemory => "host-memory",
            Self::HostDisk => "host-disk",
            Self::Pressure => "memory-pressure",
            Self::Unreadable => "host-unreadable",
            Self::Draining => "draining",
            Self::OtherClass => "other-class",
            Self::Backoff => "backoff",
        }
    }
}

/// A pool's `elastic` block. Absent, the pool uses its budget alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Elastic {
    /// CPUs left to the host. Absent, 10 % of the logical CPUs, rounded up, at least 2.
    pub reserve_cpu: Option<u32>,
    /// Memory left to the host, in MiB, written such as `16GiB`. Absent, 10 % of the total, at least 16 GiB.
    #[serde(deserialize_with = "optional_mib")]
    pub reserve_memory: Option<u64>,
    /// Disk left free, in MiB, written such as `24GiB`.
    #[serde(deserialize_with = "mib")]
    pub reserve_disk: u64,
    /// The memory pressure that closes the [`Gate`]: whole percent of `some avg10`, 1 to 100.
    pub max_memory_pressure: u32,
}

impl Default for Elastic {
    fn default() -> Self {
        Self {
            reserve_cpu: None,
            reserve_memory: None,
            reserve_disk: 24 * GIB,
            max_memory_pressure: 5,
        }
    }
}

impl Elastic {
    /// Every rule an `elastic` block must keep.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=100).contains(&self.max_memory_pressure) {
            return Err("elastic's maxMemoryPressure is a percent from 1 to 100".to_string());
        }
        Ok(())
    }
}

/// The host as last read. Sizes are MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Host {
    pub cpus: u32,
    pub memory_total: u64,
    pub memory_available: u64,
    /// `None`: the launcher keeps no store whose space it can tell, so disk sets no limit.
    pub disk_free: Option<u64>,
    /// The free disk when the pool last had no machine. `None`: not known.
    pub disk_baseline: Option<u64>,
    /// [`Gate::closed`]'s answer.
    pub under_pressure: bool,
}

/// One machine the pool holds, whatever its class and phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub cpu: u32,
    pub memory: u64,
    pub disk: u64,
    /// The memory it has resident now. `None`: not known, counted as none.
    pub resident: Option<u64>,
}

/// One class as the pool sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Class {
    pub cpu: u32,
    pub memory: u64,
    /// What a machine of it may write (its disk allowance).
    pub disk: u64,
    pub max: u32,
    /// The launcher can make it.
    pub ready: bool,
    /// Its machines, as `live_of` counts them.
    pub live: u32,
    /// `totalAssignedJobs`.
    pub assigned: u32,
    /// `totalAvailableJobs`.
    pub available: u32,
    /// What the poll in flight told GitHub; 0 when none is.
    pub advertised: u32,
}

/// Everything [`shares`], [`offer`] and [`fits`] judge by.
pub struct Input<'a> {
    pub budget_cpu: u32,
    pub budget_memory: u64,
    pub elastic: Option<&'a Elastic>,
    /// `None` with `elastic`: the host could not be read.
    pub host: Option<&'a Host>,
    pub draining: bool,
    pub held: &'a [Held],
    /// Machines (and promised offers) held by OTHER pools on the same host (Arca Fluid convergence).
    /// Counts against host CPU, host memory debt, and host disk, NEVER against this pool's own budget.
    pub others: &'a [Held],
    pub classes: &'a [Class],
}

/// How many runners a class may have in all, and what stops the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    pub runners: u32,
    pub limit: Limit,
}

/// A size such as `16GiB`, `512MiB` or `2TiB`, as MiB.
pub fn parse_mib(raw: &str) -> Option<u64> {
    let (number, unit) = raw.split_at(raw.find(|c: char| !c.is_ascii_digit())?);
    let number: u64 = number.parse().ok()?;
    let factor = match unit {
        "MiB" => 1,
        "GiB" => 1024,
        "TiB" => 1024 * 1024,
        _ => return None,
    };
    number.checked_mul(factor).filter(|mib| *mib > 0)
}

fn mib<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_mib(&text)
        .ok_or_else(|| serde::de::Error::custom("a size is a whole number of MiB, GiB or TiB"))
}

fn optional_mib<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    mib(deserializer).map(Some)
}

/// A machine's size, or a sum of sizes.
#[derive(Debug, Clone, Copy, Default)]
struct Size {
    cpu: u64,
    memory: u64,
    disk: u64,
}

impl Size {
    fn of(class: &Class) -> Self {
        Self {
            cpu: u64::from(class.cpu),
            memory: class.memory,
            disk: class.disk,
        }
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            cpu: self.cpu.checked_add(other.cpu)?,
            memory: self.memory.checked_add(other.memory)?,
            disk: self.disk.checked_add(other.disk)?,
        })
    }

    fn total<'a>(machines: impl Iterator<Item = &'a Held>) -> Self {
        machines.fold(Self::default(), |sum, machine| Self {
            cpu: sum.cpu.saturating_add(u64::from(machine.cpu)),
            memory: sum.memory.saturating_add(machine.memory),
            disk: sum.disk.saturating_add(machine.disk),
        })
    }
}

/// What is left of CPU or memory: of the pool's budget and, when the host is judged too, of the host.
#[derive(Debug, Clone, Copy)]
struct Bound {
    budget: u64,
    host: Option<u64>,
}

impl Bound {
    fn free(self) -> u64 {
        self.host.map_or(self.budget, |host| self.budget.min(host))
    }

    fn budget_is_smaller(self) -> bool {
        self.host.is_none_or(|host| self.budget < host)
    }

    fn less(self, amount: u64) -> Self {
        Self {
            budget: self.budget.saturating_sub(amount),
            host: self.host.map(|host| host.saturating_sub(amount)),
        }
    }

    fn more(self, amount: u64) -> Self {
        Self {
            budget: self.budget.saturating_add(amount),
            host: self.host.map(|host| host.saturating_add(amount)),
        }
    }
}

/// What is free for new machines.
#[derive(Debug, Clone, Copy)]
struct Room {
    cpu: Bound,
    memory: Bound,
    /// `None`: disk sets no limit.
    disk: Option<u64>,
}

impl Room {
    /// The room now. Without `elastic`, or with a host that could not be read, the budget alone.
    fn of(input: &Input<'_>) -> Self {
        let pool = Size::total(input.held.iter());
        let budget_cpu = u64::from(input.budget_cpu).saturating_sub(pool.cpu);
        let budget_memory = input.budget_memory.saturating_sub(pool.memory);
        let Some((elastic, host)) = input.elastic.zip(input.host) else {
            return Self {
                cpu: Bound {
                    budget: budget_cpu,
                    host: None,
                },
                memory: Bound {
                    budget: budget_memory,
                    host: None,
                },
                disk: None,
            };
        };
        let everyone = || input.held.iter().chain(input.others);
        let all = Size::total(everyone());
        let reserve_cpu = elastic
            .reserve_cpu
            .unwrap_or_else(|| host.cpus.div_ceil(10).max(2));
        let reserve_memory = elastic
            .reserve_memory
            .unwrap_or_else(|| host.memory_total.div_ceil(10).max(16 * GIB));
        let debt = everyone().fold(0u64, |debt, machine| {
            let resident = machine.resident.unwrap_or(0);
            debt.saturating_add(machine.memory.saturating_sub(resident))
        });
        let host_cpu = u64::from(host.cpus.saturating_sub(reserve_cpu)).saturating_sub(all.cpu);
        let host_memory = host
            .memory_available
            .saturating_sub(reserve_memory)
            .saturating_sub(debt);
        let disk = host.disk_free.map(|free| {
            let spare = free.saturating_sub(elastic.reserve_disk);
            match host.disk_baseline {
                Some(baseline) => spare.min(
                    baseline
                        .saturating_sub(elastic.reserve_disk)
                        .saturating_sub(all.disk),
                ),
                None => spare.saturating_sub(all.disk),
            }
        });
        Self {
            cpu: Bound {
                budget: budget_cpu,
                host: Some(host_cpu),
            },
            memory: Bound {
                budget: budget_memory,
                host: Some(host_memory),
            },
            disk,
        }
    }

    /// How many machines of `size` fit: `u64::MAX` for a size of nothing.
    fn count(&self, size: Size) -> u64 {
        let per = |free: u64, each: u64| free.checked_div(each).unwrap_or(u64::MAX);
        per(self.cpu.free(), size.cpu)
            .min(per(self.memory.free(), size.memory))
            .min(self.disk.map_or(u64::MAX, |disk| per(disk, size.disk)))
    }

    /// The first of CPU, memory and disk that does not hold one machine of `size`.
    fn short(&self, size: Size) -> Option<Limit> {
        if size.cpu > self.cpu.free() {
            Some(if self.cpu.budget_is_smaller() {
                Limit::BudgetCpu
            } else {
                Limit::HostCpu
            })
        } else if size.memory > self.memory.free() {
            Some(if self.memory.budget_is_smaller() {
                Limit::BudgetMemory
            } else {
                Limit::HostMemory
            })
        } else if self.disk.is_some_and(|disk| size.disk > disk) {
            Some(Limit::HostDisk)
        } else {
            None
        }
    }

    fn take(&mut self, size: Size, count: u64) {
        self.cpu = self.cpu.less(size.cpu.saturating_mul(count));
        self.memory = self.memory.less(size.memory.saturating_mul(count));
        let disk = size.disk.saturating_mul(count);
        self.disk = self.disk.map(|left| left.saturating_sub(disk));
    }

    /// The room with `size` given back.
    fn plus(self, size: Size) -> Self {
        Self {
            cpu: self.cpu.more(size.cpu),
            memory: self.memory.more(size.memory),
            disk: self.disk.map(|left| left.saturating_add(size.disk)),
        }
    }
}

/// Why no class of the pool may grow at all, if anything says so.
fn frozen(input: &Input<'_>) -> Option<Limit> {
    if input.draining {
        return Some(Limit::Draining);
    }
    input.elastic?;
    match input.host {
        None => Some(Limit::Unreadable),
        Some(host) => host.under_pressure.then_some(Limit::Pressure),
    }
}

/// One slot for every class that has no machine, the largest first. `false`: one of them does not fit now but would
/// with the pool empty, so no class grows in this call.
fn keep_slots(input: &Input<'_>, room: &mut Room, given: &mut [u32]) -> bool {
    let pool = Size::total(input.held.iter());
    let mut idle: Vec<(usize, &Class)> = input
        .classes
        .iter()
        .enumerate()
        .filter(|(_, class)| class.ready && class.live == 0 && class.max > 0)
        .collect();
    idle.sort_by_key(|&(index, class)| (Reverse(class.memory), Reverse(class.cpu), index));
    for (index, class) in idle {
        let size = Size::of(class);
        if room.count(size) > 0 {
            room.take(size, 1);
            given[index] = 1;
        } else if room.plus(pool).count(size) > 0 {
            return false;
        }
    }
    true
}

/// Whether a class has jobs waiting for more runners than GitHub has been told of.
fn hungry(class: &Class) -> bool {
    class.available > 0 || class.assigned > 0 && class.assigned >= class.advertised
}

/// Gives the classes that are `hungry`, or those that are not, one machine each in index order, round after round,
/// while something fits. Whole rounds are given at once, so the work does not depend on how large a `max` or how small
/// a size is: after each pass of this loop at least one class is at its max or no longer fits.
fn grow(input: &Input<'_>, room: &mut Room, given: &mut [u32], want_hungry: bool) {
    let headroom =
        |class: &Class, given: u32| class.max.saturating_sub(class.live).saturating_sub(given);
    loop {
        let open: Vec<(usize, &Class)> = input
            .classes
            .iter()
            .enumerate()
            .filter(|&(index, class)| {
                class.ready
                    && hungry(class) == want_hungry
                    && headroom(class, given[index]) > 0
                    && room.count(Size::of(class)) > 0
            })
            .collect();
        let Some(fewest) = open
            .iter()
            .map(|&(index, class)| headroom(class, given[index]))
            .min()
        else {
            return;
        };
        // A round too large to add up holds no whole round.
        let round = open.iter().try_fold(Size::default(), |sum, &(_, class)| {
            sum.checked_add(Size::of(class))
        });
        let rounds = round.map_or(0, |round| room.count(round));
        let rounds = u32::try_from(rounds).unwrap_or(u32::MAX).min(fewest);
        for &(index, class) in &open {
            room.take(Size::of(class), u64::from(rounds));
            given[index] += rounds;
        }
        for &(index, class) in &open {
            let size = Size::of(class);
            if headroom(class, given[index]) > 0 && room.count(size) > 0 {
                room.take(size, 1);
                given[index] += 1;
            }
        }
    }
}

/// How many runners each class may have in all, in the order of `input.classes`. Running jobs are never affected: a
/// limit only keeps new machines from being made.
pub fn shares(input: &Input<'_>) -> Vec<Share> {
    let unmade = Share {
        runners: 0,
        limit: Limit::Snapshot,
    };
    if let Some(limit) = frozen(input) {
        return input
            .classes
            .iter()
            .map(|class| {
                if class.ready {
                    Share {
                        runners: class.live.min(class.max),
                        limit,
                    }
                } else {
                    unmade
                }
            })
            .collect();
    }
    let mut room = Room::of(input);
    let mut given = vec![0; input.classes.len()];
    if keep_slots(input, &mut room, &mut given) {
        grow(input, &mut room, &mut given, true);
        grow(input, &mut room, &mut given, false);
    }
    input
        .classes
        .iter()
        .zip(given)
        .map(|(class, given)| {
            if !class.ready {
                return unmade;
            }
            let runners = class.live.saturating_add(given).min(class.max);
            let limit = if runners >= class.max {
                Limit::ClassMax
            } else {
                room.short(Size::of(class)).unwrap_or(Limit::OtherClass)
            };
            Share { runners, limit }
        })
        .collect()
}

/// What to tell GitHub for `class` now: its share, less what polls in flight still promise to other classes.
///
/// `shares` is [`shares`]' answer for the same `input`, and `class` an index into its classes.
pub fn offer(input: &Input<'_>, shares: &[Share], class: usize) -> u32 {
    let mut room = Room::of(input);
    for (index, (other, share)) in input.classes.iter().zip(shares).enumerate() {
        if index != class {
            let promised = share.runners.max(other.advertised);
            let coming = promised.saturating_sub(other.live);
            room.take(Size::of(other), u64::from(coming));
        }
    }
    let wanted = &input.classes[class];
    let more = u32::try_from(room.count(Size::of(wanted))).unwrap_or(u32::MAX);
    let floor = if wanted.ready {
        wanted.live.min(wanted.max)
    } else {
        0
    };
    wanted
        .live
        .saturating_add(more)
        .min(shares[class].runners)
        .max(floor)
}

/// Whether one more machine of `class` can start now, for a job that is already the pool's. It judges the room, not the
/// class's max, which the caller keeps.
///
/// Draining and an unreadable host do not stop it, since a job GitHub already gave the pool must run; an unreadable host
/// leaves the budget alone to judge by.
pub fn fits(input: &Input<'_>, class: usize) -> bool {
    let wanted = &input.classes[class];
    let pressed = input.elastic.is_some() && input.host.is_some_and(|host| host.under_pressure);
    wanted.ready && !pressed && Room::of(input).count(Size::of(wanted)) > 0
}

/// A class's disk allowance when the config names none: 12 GiB from 16 GiB of memory up, 4 GiB below.
pub const fn default_disk(memory: u64) -> u64 {
    if memory >= 16 * GIB {
        12 * GIB
    } else {
        4 * GIB
    }
}

/// The memory pressure gate: closes at once at the limit, opens after 30 s below it.
#[derive(Debug, Default)]
pub struct Gate {
    shut: bool,
    /// Since when a shut gate has seen no pressure at the limit.
    below_since: Option<u64>,
}

impl Gate {
    /// Takes one reading and answers whether the gate is closed. No reading counts as no pressure: a host that tells
    /// none never closes the gate, and a closed gate that stops getting readings opens after the same 30 s.
    pub fn closed(&mut self, some_avg10: Option<f64>, max_percent: u32, now_ms: u64) -> bool {
        if some_avg10.is_some_and(|pressure| pressure >= f64::from(max_percent)) {
            self.shut = true;
            self.below_since = None;
        } else if self.shut {
            let since = *self.below_since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= GATE_OPENS_AFTER_MS {
                self.shut = false;
                self.below_since = None;
            }
        }
        self.shut
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A ready class with no machine and no job, its sizes in GiB.
    fn class(cpu: u32, memory: u64, disk: u64) -> Class {
        Class {
            cpu,
            memory: memory * GIB,
            disk: disk * GIB,
            max: 100,
            ready: true,
            live: 0,
            assigned: 0,
            available: 0,
            advertised: 0,
        }
    }

    fn large() -> Class {
        class(4, 16, 12)
    }

    fn small() -> Class {
        class(2, 4, 4)
    }

    fn live(live: u32, class: Class) -> Class {
        Class { live, ..class }
    }

    fn flooded(class: Class) -> Class {
        Class {
            available: 100,
            ..class
        }
    }

    /// `count` machines of a class, none of whose memory is resident.
    fn machines(count: u32, class: Class) -> Vec<Held> {
        let held = Held {
            cpu: class.cpu,
            memory: class.memory,
            disk: class.disk,
            resident: None,
        };
        (0..count).map(|_| held).collect()
    }

    /// A budget, in CPUs and GiB, and no `elastic`.
    fn budget<'a>(cpu: u32, memory: u64, held: &'a [Held], classes: &'a [Class]) -> Input<'a> {
        Input {
            budget_cpu: cpu,
            budget_memory: memory * GIB,
            elastic: None,
            host: None,
            draining: false,
            held,
            others: &[],
            classes,
        }
    }

    /// A host with far more than any test takes.
    fn host() -> Host {
        Host {
            cpus: 1000,
            memory_total: 4000 * GIB,
            memory_available: 4000 * GIB,
            disk_free: Some(8000 * GIB),
            disk_baseline: None,
            under_pressure: false,
        }
    }

    /// Reserves that do not depend on the host: 4 CPUs, 16 GiB and 24 GiB.
    fn reserves() -> Elastic {
        Elastic {
            reserve_cpu: Some(4),
            reserve_memory: Some(16 * GIB),
            ..Elastic::default()
        }
    }

    /// A budget far above the host, so the host alone binds.
    fn on_host<'a>(
        elastic: &'a Elastic,
        host: &'a Host,
        held: &'a [Held],
        classes: &'a [Class],
    ) -> Input<'a> {
        Input {
            elastic: Some(elastic),
            host: Some(host),
            ..budget(1000, 4000, held, classes)
        }
    }

    fn share(runners: u32, limit: Limit) -> Share {
        Share { runners, limit }
    }

    struct Rng(u64);

    impl Rng {
        fn seeded(seed: u64) -> Self {
            Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }

        fn small(&mut self, bound: u32) -> u32 {
            self.below(u64::from(bound)) as u32
        }

        fn maybe(&mut self, bound: u64) -> Option<u64> {
            (self.below(2) == 0).then(|| self.below(bound))
        }
    }

    #[test]
    fn one_class_without_elastic_is_the_old_formula() {
        for seed in 1..=5000 {
            let mut rng = Rng::seeded(seed);
            let budget_cpu = rng.small(129);
            let budget_memory = rng.below(512 * GIB);
            let class = Class {
                cpu: 1 + rng.small(16),
                memory: 1 + rng.below(64 * GIB),
                max: rng.small(20),
                live: rng.small(12),
                assigned: rng.small(5),
                available: rng.small(5),
                advertised: rng.small(5),
                ..large()
            };
            let held: Vec<Held> = (0..rng.below(12))
                .map(|_| Held {
                    cpu: 1 + rng.small(16),
                    memory: 1 + rng.below(64 * GIB),
                    disk: rng.below(64 * GIB),
                    resident: rng.maybe(64 * GIB),
                })
                .collect();
            let cpu_used: u32 = held.iter().map(|machine| machine.cpu).sum();
            let memory_used: u64 = held.iter().map(|machine| machine.memory).sum();
            let free_cpu = budget_cpu.saturating_sub(cpu_used) / class.cpu.max(1);
            let free_memory = budget_memory.saturating_sub(memory_used) / class.memory.max(1);
            let more = u32::try_from(u64::from(free_cpu).min(free_memory)).unwrap_or(u32::MAX);
            let expected = class.live.saturating_add(more).min(class.max);

            let classes = [class];
            let input = Input {
                budget_memory,
                ..budget(budget_cpu, 0, &held, &classes)
            };
            let shares = shares(&input);
            assert_eq!(shares[0].runners, expected, "seed {seed}");
            assert_eq!(offer(&input, &shares, 0), expected, "seed {seed}");
        }
    }

    #[test]
    fn each_size_binds_and_is_named() {
        let elastic = reserves();
        let free = host();
        let one = [large()];
        let two_live = [live(2, large())];
        let unready = [Class {
            ready: false,
            ..large()
        }];
        let at_max = [Class { max: 1, ..large() }];
        let cpus = Host { cpus: 16, ..host() };
        let memory = Host {
            memory_available: 64 * GIB,
            ..host()
        };
        let disk = Host {
            disk_free: Some(64 * GIB),
            ..host()
        };
        let pressed = Host {
            under_pressure: true,
            ..host()
        };
        let two_held = machines(2, large());
        // A large class that waits for the two small machines to end, and the small class that must not replace them.
        let waiting = [large(), flooded(live(2, small()))];
        let small_held = machines(2, small());

        let rows: [(&str, Input<'_>, usize, Share); 11] = [
            (
                "snapshot",
                budget(100, 1000, &[], &unready),
                0,
                share(0, Limit::Snapshot),
            ),
            (
                "class max",
                budget(100, 1000, &[], &at_max),
                0,
                share(1, Limit::ClassMax),
            ),
            (
                "budget cpu",
                budget(8, 1000, &[], &one),
                0,
                share(2, Limit::BudgetCpu),
            ),
            (
                "budget memory",
                budget(100, 32, &[], &one),
                0,
                share(2, Limit::BudgetMemory),
            ),
            (
                "host cpu",
                on_host(&elastic, &cpus, &[], &one),
                0,
                share(3, Limit::HostCpu),
            ),
            (
                "host memory",
                on_host(&elastic, &memory, &[], &one),
                0,
                share(3, Limit::HostMemory),
            ),
            (
                "host disk",
                on_host(&elastic, &disk, &[], &one),
                0,
                share(3, Limit::HostDisk),
            ),
            (
                "pressure",
                on_host(&elastic, &pressed, &two_held, &two_live),
                0,
                share(2, Limit::Pressure),
            ),
            (
                "unreadable",
                Input {
                    host: None,
                    ..on_host(&elastic, &free, &two_held, &two_live)
                },
                0,
                share(2, Limit::Unreadable),
            ),
            (
                "draining",
                Input {
                    draining: true,
                    ..budget(100, 1000, &two_held, &two_live)
                },
                0,
                share(2, Limit::Draining),
            ),
            (
                "other class",
                budget(100, 20, &small_held, &waiting),
                1,
                share(2, Limit::OtherClass),
            ),
        ];
        for (name, input, class, expected) in rows {
            assert_eq!(shares(&input)[class], expected, "{name}");
        }
    }

    #[test]
    fn limits_have_their_names() {
        let names = [
            (Limit::Snapshot, "snapshot-not-ready"),
            (Limit::ClassMax, "class-max"),
            (Limit::BudgetCpu, "budget-cpu"),
            (Limit::BudgetMemory, "budget-memory"),
            (Limit::HostCpu, "host-cpu"),
            (Limit::HostMemory, "host-memory"),
            (Limit::HostDisk, "host-disk"),
            (Limit::Pressure, "memory-pressure"),
            (Limit::Unreadable, "host-unreadable"),
            (Limit::Draining, "draining"),
            (Limit::OtherClass, "other-class"),
            (Limit::Backoff, "backoff"),
        ];
        for (limit, name) in names {
            assert_eq!(limit.as_str(), name);
        }
    }

    #[test]
    fn memory_that_is_owed_is_not_offered() {
        let held: Vec<Held> = machines(2, large())
            .into_iter()
            .map(|machine| Held {
                resident: Some(2 * GIB),
                ..machine
            })
            .collect();
        let host = Host {
            memory_available: 64 * GIB,
            ..host()
        };
        let elastic = reserves();
        // 64 available, 16 kept, 28 owed: 20 free, one more large.
        let classes = [live(2, large())];
        let input = on_host(&elastic, &host, &held, &classes);
        assert_eq!(shares(&input)[0], share(3, Limit::HostMemory));
    }

    #[test]
    fn absent_reserves_are_a_tenth_with_a_floor() {
        let elastic = Elastic::default();
        let one = [class(1, 1, 0)];
        // CPUs: a tenth rounded up, at least 2.
        for (cpus, free) in [(8, 6), (20, 18), (64, 57)] {
            let host = Host { cpus, ..host() };
            let input = on_host(&elastic, &host, &[], &one);
            assert_eq!(shares(&input)[0], share(free, Limit::HostCpu), "{cpus}");
        }
        // Memory: a tenth, at least 16 GiB.
        for (total, free) in [(64, 48), (320, 288)] {
            let host = Host {
                memory_total: total * GIB,
                memory_available: total * GIB,
                ..host()
            };
            let classes = [class(0, 1, 0)];
            let input = on_host(&elastic, &host, &[], &classes);
            assert_eq!(shares(&input)[0].runners, 100.min(free), "{total}");
            let classes = [Class {
                max: 1000,
                ..classes[0]
            }];
            let input = on_host(&elastic, &host, &[], &classes);
            assert_eq!(shares(&input)[0], share(free, Limit::HostMemory), "{total}");
        }
    }

    #[test]
    fn the_disk_baseline_counts_what_running_jobs_may_still_write() {
        let elastic = reserves();
        let held = machines(3, large());
        let classes = [live(3, large())];
        // Free 100, baseline 100, 24 kept, 36 allowed to the three: 40, three more.
        let host_with = Host {
            disk_free: Some(100 * GIB),
            disk_baseline: Some(100 * GIB),
            ..host()
        };
        let input = on_host(&elastic, &host_with, &held, &classes);
        assert_eq!(shares(&input)[0], share(6, Limit::HostDisk));
        // No baseline and 76 free: 76 − 24 − 36 = 16, one more.
        let host_without = Host {
            disk_free: Some(76 * GIB),
            disk_baseline: None,
            ..host()
        };
        let input = on_host(&elastic, &host_without, &held, &classes);
        assert_eq!(shares(&input)[0], share(4, Limit::HostDisk));
        // No store to measure: disk sets no limit.
        let unmeasured = Host {
            disk_free: None,
            ..host_without
        };
        let input = on_host(&elastic, &unmeasured, &held, &classes);
        assert_eq!(shares(&input)[0], share(100, Limit::ClassMax));
    }

    #[test]
    fn an_idle_large_class_keeps_one_slot_while_small_jobs_flood() {
        // From an empty pool.
        let classes = [large(), flooded(small())];
        let input = budget(100, 68, &[], &classes);
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 1);
        assert_eq!(answer[1].runners, 13);
        assert_eq!(offer(&input, &answer, 1), 13);
        assert_eq!(offer(&input, &answer, 0), 1);
        // With the small machines running, the slot is still there.
        let held = machines(13, small());
        let classes = [large(), flooded(live(13, small()))];
        let input = budget(100, 68, &held, &classes);
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 1);
        assert_eq!(answer[1].runners, 13);
        assert!(fits(&input, 0));
    }

    #[test]
    fn an_idle_small_class_keeps_one_slot_while_large_jobs_flood() {
        let classes = [flooded(large()), small()];
        let input = budget(100, 68, &[], &classes);
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 4);
        assert_eq!(answer[1].runners, 1);
        // Three large ones running and one ended: the small slot is taken first again.
        let held = machines(3, large());
        let classes = [flooded(live(3, large())), small()];
        let input = budget(100, 68, &held, &classes);
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 4);
        assert_eq!(answer[1].runners, 1);
    }

    #[test]
    fn a_large_job_waits_for_a_hole_and_gets_it() {
        // Eight small machines fill 32 GiB. They end one at a time.
        for running in (5..=8).rev() {
            let held = machines(running, small());
            let classes = [flooded(large()), flooded(live(running, small()))];
            let input = budget(100, 32, &held, &classes);
            let answer = shares(&input);
            assert_eq!(answer[0].runners, 0, "{running} small");
            assert_eq!(answer[1].runners, running, "{running} small");
            assert_eq!(offer(&input, &answer, 1), running, "{running} small");
            assert!(!fits(&input, 0), "{running} small");
        }
        let held = machines(4, small());
        let classes = [flooded(large()), flooded(live(4, small()))];
        let input = budget(100, 32, &held, &classes);
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 1);
        assert_eq!(answer[1].runners, 4);
        assert!(fits(&input, 0));
        // A large machine that could never fit holds nobody back.
        let held = machines(1, small());
        let classes = [flooded(large()), flooded(live(1, small()))];
        let input = budget(100, 12, &held, &classes);
        let answer = shares(&input);
        assert_eq!(answer[0], share(0, Limit::BudgetMemory));
        assert_eq!(answer[1], share(3, Limit::BudgetMemory));
    }

    #[test]
    fn an_unreadable_host_offers_what_runs() {
        let elastic = reserves();
        let held = machines(2, large());
        let classes = [flooded(live(2, large())), flooded(small())];
        let input = Input {
            elastic: Some(&elastic),
            ..budget(100, 100, &held, &classes)
        };
        let answer = shares(&input);
        assert_eq!(
            answer,
            [share(2, Limit::Unreadable), share(0, Limit::Unreadable)]
        );
        assert_eq!(offer(&input, &answer, 0), 2);
        assert_eq!(offer(&input, &answer, 1), 0);
        // A job that is already the pool's is judged by the budget.
        assert!(fits(&input, 0));
        let full = Input {
            budget_memory: 32 * GIB,
            ..input
        };
        assert!(!fits(&full, 0));
    }

    #[test]
    fn draining_offers_what_runs_and_starts_what_is_ours() {
        let held = machines(2, large());
        let classes = [
            flooded(live(2, large())),
            flooded(small()),
            Class {
                ready: false,
                ..small()
            },
        ];
        let input = Input {
            draining: true,
            ..budget(100, 100, &held, &classes)
        };
        let answer = shares(&input);
        assert_eq!(
            answer,
            [
                share(2, Limit::Draining),
                share(0, Limit::Draining),
                share(0, Limit::Snapshot)
            ]
        );
        assert_eq!(offer(&input, &answer, 0), 2);
        assert_eq!(offer(&input, &answer, 1), 0);
        assert!(fits(&input, 1));
        assert!(!fits(&input, 2));
        let full = Input {
            budget_memory: 32 * GIB,
            ..input
        };
        assert!(!fits(&full, 1));
    }

    #[test]
    fn the_gate_closes_at_once_and_opens_after_thirty_seconds() {
        let mut gate = Gate::default();
        assert!(!gate.closed(Some(4.9), 5, 0));
        assert!(gate.closed(Some(5.0), 5, 1_000));
        assert!(gate.closed(Some(0.0), 5, 2_000));
        assert!(gate.closed(Some(0.0), 5, 31_999));
        assert!(!gate.closed(Some(0.0), 5, 32_000));
        // Pressure that comes back starts the 30 s again.
        assert!(gate.closed(Some(80.0), 5, 40_000));
        assert!(gate.closed(Some(0.0), 5, 41_000));
        assert!(gate.closed(Some(6.0), 5, 61_000));
        assert!(gate.closed(Some(0.0), 5, 62_000));
        assert!(gate.closed(Some(0.0), 5, 91_999));
        assert!(!gate.closed(Some(0.0), 5, 92_000));
        // No reading leaves it open.
        let mut gate = Gate::default();
        assert!(!gate.closed(None, 1, 0));
        assert!(!gate.closed(None, 1, 60_000));

        let elastic = reserves();
        let pressed = Host {
            under_pressure: true,
            ..host()
        };
        let classes = [large()];
        assert!(!fits(&on_host(&elastic, &pressed, &[], &classes), 0));
        assert!(fits(&on_host(&elastic, &host(), &[], &classes), 0));
    }

    /// `Σ (advertised − live) × size`, what GitHub may still send machines for, stays inside the room in all three
    /// sizes, whatever order the classes poll in.
    #[test]
    fn offers_never_add_up_to_more_than_the_room() {
        let mut promises = 0u32;
        for seed in 1..=5000 {
            let mut rng = Rng::seeded(seed);
            let count = 1 + rng.below(3) as usize;
            let mut classes: Vec<Class> = (0..count)
                .map(|_| Class {
                    cpu: 1 + rng.small(8),
                    memory: (1 + rng.below(16)) * GIB,
                    disk: rng.below(13) * GIB,
                    max: rng.small(12),
                    ready: rng.below(8) != 0,
                    live: rng.small(3),
                    assigned: rng.small(5),
                    available: u32::from(rng.below(4) == 0),
                    advertised: 0,
                })
                .collect();
            let mut held = Vec::new();
            for class in &classes {
                for machine in machines(class.live, *class) {
                    held.push(Held {
                        resident: rng.maybe(machine.memory),
                        ..machine
                    });
                }
            }
            let others: Vec<Held> = (0..rng.below(3))
                .map(|_| Held {
                    cpu: rng.small(8),
                    memory: rng.below(16) * GIB,
                    disk: rng.below(13) * GIB,
                    resident: None,
                })
                .collect();
            let elastic = Elastic {
                reserve_cpu: rng.maybe(5).map(|cpu| cpu as u32),
                reserve_memory: rng.maybe(16 * GIB),
                reserve_disk: rng.below(16) * GIB,
                ..Elastic::default()
            };
            let total = (32 + rng.below(256)) * GIB;
            let host = Host {
                cpus: 8 + rng.small(96),
                memory_total: total,
                memory_available: total - rng.below(total / 2),
                disk_free: rng.maybe(400 * GIB),
                disk_baseline: rng.maybe(400 * GIB),
                under_pressure: rng.below(10) == 0,
            };
            let elastic = (rng.below(3) != 0).then_some(elastic);
            let host = (rng.below(10) != 0).then_some(host);
            let draining = rng.below(10) == 0;
            let budget_cpu = 8 + rng.small(64);
            let budget_memory = 16 + rng.below(128);

            let mut polled = vec![false; count];
            for step in 0..20 {
                let class = rng.below(count as u64) as usize;
                let offered = {
                    let input = Input {
                        elastic: elastic.as_ref(),
                        host: host.as_ref(),
                        draining,
                        others: &others,
                        ..budget(budget_cpu, budget_memory, &held, &classes)
                    };
                    offer(&input, &shares(&input), class)
                };
                classes[class].advertised = offered;
                polled[class] = true;
                if !polled.iter().all(|polled| *polled) {
                    continue;
                }
                let input = Input {
                    elastic: elastic.as_ref(),
                    host: host.as_ref(),
                    others: &others,
                    ..budget(budget_cpu, budget_memory, &held, &classes)
                };
                let room = Room::of(&input);
                let coming = |size: fn(&Class) -> u64| -> u64 {
                    classes
                        .iter()
                        .map(|class| {
                            u64::from(class.advertised.saturating_sub(class.live)) * size(class)
                        })
                        .sum()
                };
                let cpu = coming(|class| u64::from(class.cpu));
                let memory = coming(|class| class.memory);
                let disk = coming(|class| class.disk);
                assert!(cpu <= room.cpu.free(), "cpu, seed {seed}, step {step}");
                assert!(
                    memory <= room.memory.free(),
                    "memory, seed {seed}, step {step}"
                );
                assert!(
                    room.disk.is_none_or(|free| disk <= free),
                    "disk, seed {seed}, step {step}"
                );
                promises += u32::from(cpu > 0);
            }
        }
        assert!(promises > 10_000, "the cases promise something: {promises}");
    }

    #[test]
    fn the_block_reads_its_sizes_and_refuses_what_it_does_not_know() {
        let elastic: Elastic = serde_json::from_value(json!({})).expect("defaults");
        assert_eq!(elastic, Elastic::default());
        assert_eq!(elastic.reserve_cpu, None);
        assert_eq!(elastic.reserve_memory, None);
        assert_eq!(elastic.reserve_disk, 24 * GIB);
        assert_eq!(elastic.max_memory_pressure, 5);
        elastic.check().expect("valid");

        let elastic: Elastic = serde_json::from_value(json!({
            "reserveCpu": 3,
            "reserveMemory": "16GiB",
            "reserveDisk": "1TiB",
            "maxMemoryPressure": 100
        }))
        .expect("a block");
        assert_eq!(elastic.reserve_cpu, Some(3));
        assert_eq!(elastic.reserve_memory, Some(16 * GIB));
        assert_eq!(elastic.reserve_disk, 1024 * GIB);
        elastic.check().expect("valid");

        for refused in [
            json!({ "reserveGpu": 1 }),
            json!({ "reserveMemory": "16GB" }),
            json!({ "reserveDisk": 24 }),
        ] {
            assert!(
                serde_json::from_value::<Elastic>(refused.clone()).is_err(),
                "{refused}"
            );
        }
        for pressure in [0, 101] {
            let elastic: Elastic =
                serde_json::from_value(json!({ "maxMemoryPressure": pressure })).expect("a block");
            assert!(elastic.check().is_err(), "{pressure}");
        }
    }

    #[test]
    fn other_pools_lower_host_room_but_not_this_pools_budget() {
        let elastic = reserves();
        let host = Host {
            cpus: 32,
            memory_available: 80 * GIB,
            disk_free: Some(88 * GIB),
            ..host()
        };
        let classes = [large()];
        let alone = on_host(&elastic, &host, &[], &classes);
        assert_eq!(shares(&alone)[0], share(4, Limit::HostMemory));

        let machine = |cpu, memory: u64, disk: u64, resident: Option<u64>| Held {
            cpu,
            memory: memory * GIB,
            disk: disk * GIB,
            resident: resident.map(|resident| resident * GIB),
        };
        let rows = [
            ("cpu", machine(20, 0, 0, None), share(2, Limit::HostCpu)),
            (
                "memory owed",
                machine(0, 32, 0, None),
                share(2, Limit::HostMemory),
            ),
            (
                "memory resident",
                machine(0, 32, 0, Some(32)),
                share(4, Limit::HostMemory),
            ),
            ("disk", machine(0, 0, 48, None), share(1, Limit::HostDisk)),
        ];
        for (name, other, expected) in rows {
            let others = [other];
            let input = Input {
                others: &others,
                ..on_host(&elastic, &host, &[], &classes)
            };
            let answer = shares(&input);
            assert_eq!(answer[0], expected, "{name}");
            assert_eq!(offer(&input, &answer, 0), expected.runners, "{name}");
        }

        // The pool's own budget does not count them, and a pool without `elastic` does not look at them.
        let others = [machine(20, 40, 40, None)];
        let roomy = self::host();
        for elastic in [Some(&elastic), None] {
            let input = Input {
                elastic,
                host: Some(&roomy),
                others: &others,
                ..budget(8, 4000, &[], &classes)
            };
            assert_eq!(shares(&input)[0], share(2, Limit::BudgetCpu));
            assert!(fits(&input, 0));
        }
        let full = [machine(28, 0, 0, None)];
        let input = Input {
            others: &full,
            ..on_host(&elastic, &host, &[], &classes)
        };
        assert!(!fits(&input, 0));
    }

    #[test]
    fn huge_maxima_and_sizes_of_nothing_end() {
        let nothing = Class {
            max: u32::MAX,
            ..class(0, 0, 0)
        };
        let classes = [flooded(nothing), nothing, Class { max: 3, ..nothing }];
        let input = budget(0, 0, &[], &classes);
        let answer = shares(&input);
        assert_eq!(answer[0], share(u32::MAX, Limit::ClassMax));
        assert_eq!(answer[1], share(u32::MAX, Limit::ClassMax));
        assert_eq!(answer[2], share(3, Limit::ClassMax));
        assert_eq!(offer(&input, &answer, 0), u32::MAX);
        assert!(fits(&input, 0));

        // One CPU each, so millions of rounds: given at once.
        let one = Class {
            max: u32::MAX,
            ..class(1, 0, 0)
        };
        let classes = [one, one];
        let answer = shares(&budget(u32::MAX, 0, &[], &classes));
        assert_eq!(answer[0], share(u32::MAX / 2 + 1, Limit::BudgetCpu));
        assert_eq!(answer[1], share(u32::MAX / 2, Limit::BudgetCpu));

        // Sizes too large to add up.
        let vast = Class {
            memory: u64::MAX,
            disk: u64::MAX,
            max: u32::MAX,
            live: 1,
            ..large()
        };
        let classes = [vast, vast];
        let input = Input {
            budget_memory: u64::MAX,
            ..budget(100, 0, &[], &classes)
        };
        let answer = shares(&input);
        assert_eq!(answer[0].runners, 2);
        assert_eq!(answer[1].runners, 1);
        assert_eq!(offer(&input, &answer, 1), 1);
    }

    #[test]
    fn a_disk_allowance_follows_the_memory() {
        assert_eq!(default_disk(16 * GIB - 1), 4 * GIB);
        assert_eq!(default_disk(16 * GIB), 12 * GIB);
    }
}
