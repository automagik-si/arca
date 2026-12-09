use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use arca_mvm_engine::LaunchError;
use arca_mvm_engine::class::ClassKey;
use arca_mvm_engine::drain::{
    DrainRouter, SERVICE_DRAIN_TIMEOUT, drain_expired, drain_host, drain_instance,
};
use arca_mvm_engine::helper::{Command, Helper, POOL_USERS, Subnet};
use arca_mvm_engine::journal::{
    FileJournalStore, InstanceState, Journal, JournalCheckpoint, JournalRecord, JournalStore,
    MemoryJournalStore, Step,
};
use arca_mvm_engine::pool::{AdmissionRequest, PoolAdmission, PoolBudget, PoolUsage};
use arca_mvm_engine::reconcile::{RECONCILE_INTERVAL, ReconcileSchedule, reconcile};

const POOL: &str = "lab";
const START: [InstanceState; 4] = [
    InstanceState::Creating,
    InstanceState::Restoring,
    InstanceState::Identifying,
    InstanceState::Running,
];

fn budget() -> PoolBudget {
    PoolBudget {
        max_instances: 16,
        max_cpu: 16_000,
        max_memory_mib: 16 * 128,
        max_slots: POOL_USERS,
        idle_ttl_s: 60,
        max_lifetime_s: 3600,
    }
}

fn pool(budget: PoolBudget) -> PoolAdmission {
    PoolAdmission::new(POOL, budget, Subnet::parse("10.2.0.0/24").unwrap()).unwrap()
}

fn request(index: u32) -> AdmissionRequest {
    AdmissionRequest {
        instance_id: format!("vm-{index}"),
        jail: format!("{POOL}-vm-{index}"),
        class_key: ClassKey::from_digest([1; 32]),
        cpu_milli: 1000,
        memory_mib: 128,
        volume: None,
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(format!("arca-journal-{}", u64::from_ne_bytes(suffix)));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn journal(&self) -> Journal<FileJournalStore> {
        Journal::open(FileJournalStore::open(&self.0).unwrap()).unwrap()
    }

    fn on_disk(&self, generation: u64) -> JournalRecord {
        let bytes = fs::read(self.record_path(generation)).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn record_path(&self, generation: u64) -> PathBuf {
        self.0.join(format!("{generation}.json"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Default)]
struct World {
    jails: BTreeMap<String, (String, String)>,
    taps: BTreeSet<String>,
    fail_end_once: bool,
}

#[derive(Default)]
struct Host(Mutex<World>);

impl Host {
    fn create(&self, record: &JournalRecord) -> Result<(), LaunchError> {
        self.make_jail(
            &record.pool_or_group,
            &record.jail,
            record.tap.as_deref().unwrap(),
        );
        Ok(())
    }

    fn make_jail(&self, pool: &str, jail: &str, tap: &str) {
        let mut world = self.0.lock().unwrap();
        assert!(world.taps.insert(tap.into()));
        assert!(
            world
                .jails
                .insert(jail.into(), (pool.into(), tap.into()))
                .is_none()
        );
    }

    fn end(&self, record: &JournalRecord) -> Result<(), LaunchError> {
        self.run(&Command::End {
            pool: record.pool_or_group.clone(),
            name: record.jail.clone(),
        })
        .map(|_| ())
    }

    fn assert_empty(&self) {
        let world = self.0.lock().unwrap();
        assert!(world.jails.is_empty(), "orphan jails: {:?}", world.jails);
        assert!(world.taps.is_empty(), "leaked taps: {:?}", world.taps);
    }
}

impl Helper for Host {
    fn run(&self, command: &Command) -> Result<String, LaunchError> {
        let mut world = self.0.lock().unwrap();
        match command {
            Command::List { pool } => {
                let names: Vec<_> = world
                    .jails
                    .iter()
                    .filter(|(_, (owner, _))| owner == pool)
                    .map(|(name, _)| name)
                    .collect();
                Ok(serde_json::to_string(&names).unwrap())
            }
            Command::End { pool, name } => {
                if let Some((owner, tap)) = world.jails.get(name).cloned() {
                    assert_eq!(&owner, pool, "cannot end a different pool's jail");
                    if std::mem::take(&mut world.fail_end_once) {
                        return Err(LaunchError("node stopped after beginning End".into()));
                    }
                    world.taps.remove(&tap);
                    world.jails.remove(name);
                }
                Ok(String::new())
            }
            _ => panic!("unexpected command: {command:?}"),
        }
    }
}

fn start(journal: &mut Journal<impl JournalStore>, host: &Host, generation: u64) {
    advance_start(journal, host, generation, &START);
}

fn advance_start(
    journal: &mut Journal<impl JournalStore>,
    host: &Host,
    generation: u64,
    states: &[InstanceState],
) {
    for &state in states {
        journal
            .advance(generation, state, |record| {
                if state == InstanceState::Creating {
                    host.create(record)?;
                }
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn reconcile_crash_matrix() {
    use InstanceState::{Creating, Destroying, Identifying, Reserved, Restoring};
    for crash_at in [Reserved, Creating, Restoring, Identifying, Destroying] {
        let dir = Scratch::new();
        let host = Host::default();
        let pool = pool(budget());
        let mut journal = dir.journal();
        let generation = pool.admit(&mut journal, request(1)).unwrap();
        assert_eq!(dir.on_disk(generation).state, Reserved);
        if crash_at != Reserved {
            for state in START {
                journal
                    .advance(generation, state, |record| {
                        assert_eq!(dir.on_disk(generation), *record, "persist before {state:?}");
                        if state == Creating {
                            host.create(record)?;
                        }
                        Ok(())
                    })
                    .unwrap();
                if state == crash_at {
                    break;
                }
            }
        }
        if crash_at == Destroying {
            host.0.lock().unwrap().fail_end_once = true;
            assert!(
                journal
                    .destroy(generation, |record| {
                        assert_eq!(dir.on_disk(generation).state, Destroying);
                        host.end(record)
                    })
                    .is_err()
            );
        }
        // The helper has also made a jail the launcher never observed.
        host.make_jail(POOL, "lab-orphan", "orphan-tap");
        drop(journal);
        fs::write(dir.0.join("record.tmp"), b"partial replacement").unwrap();

        let mut recovered = dir.journal();
        assert_eq!(recovered.get(generation).unwrap().state, crash_at);
        // Model a restarted launcher with no in-memory jail or reservation state.
        reconcile(&mut recovered, &[], &host, &pool).unwrap();
        host.assert_empty();
        assert_eq!(
            pool.usage(&recovered),
            PoolUsage::default(),
            "leaked reservations after {crash_at:?}"
        );
        assert!(!dir.record_path(generation).exists());
        let clean = reconcile(&mut recovered, &[], &host, &pool).unwrap();
        assert_eq!(clean.ended_orphans + clean.ended_generations, 0);
    }
}

#[test]
fn newest_generation_fences_a_shared_volume_until_the_predecessor_is_gone() {
    use InstanceState::{Creating, Running};
    let dir = Scratch::new();
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = dir.journal();
    assert!(
        FileJournalStore::open(&dir.0).is_err(),
        "one writer per journal"
    );
    let on_volume = |index| AdmissionRequest {
        volume: Some("disk".into()),
        ..request(index)
    };
    let first = pool.admit(&mut journal, on_volume(1)).unwrap();
    start(&mut journal, &host, first);
    let second = pool.admit(&mut journal, on_volume(2)).unwrap();
    assert!(second > first);
    assert_eq!(journal.active_generation("disk"), Some(second));
    assert!(
        journal
            .advance::<()>(second, Creating, |_| panic!("volume is still occupied"))
            .is_err()
    );
    journal.destroy(first, |record| host.end(record)).unwrap();
    start(&mut journal, &host, second);

    // Make a newer durable claim and crash before ending the superseded jail.
    let third = pool.admit(&mut journal, on_volume(3)).unwrap();
    drop(journal);
    let mut recovered = dir.journal();
    assert_eq!(recovered.active_generation("disk"), Some(third));
    assert_eq!(recovered.get(second).unwrap().state, Running);
    reconcile(&mut recovered, &[], &host, &pool).unwrap();
    assert!(recovered.get(second).is_none());
    assert!(recovered.get(third).is_none());
    assert_eq!(recovered.active_generation("disk"), None);
    host.assert_empty();

    let fourth = pool.admit(&mut recovered, on_volume(4)).unwrap();
    assert!(fourth > third);
}

#[test]
fn compaction_keeps_predecessors_fenced_even_after_reopening() {
    for legacy in [false, true] {
        let dir = Scratch::new();
        let host = Host::default();
        let pool = pool(budget());
        let mut journal = dir.journal();
        let on_volume = |index| AdmissionRequest {
            volume: Some("disk".into()),
            ..request(index)
        };
        let first = pool.admit(&mut journal, on_volume(1)).unwrap();
        start(&mut journal, &host, first);
        let second = pool.admit(&mut journal, on_volume(2)).unwrap();
        if legacy {
            let mut finished = journal.get(second).unwrap().clone();
            finished.state = InstanceState::Gone;
            finished.step = Step::ReleaseResources;
            finished.inverse = None;
            drop(journal);
            FileJournalStore::open(&dir.0)
                .unwrap()
                .save(&finished)
                .unwrap();
        } else {
            journal.destroy(second, |record| host.end(record)).unwrap();
            assert_eq!(journal.active_generation("disk"), None);
            drop(journal);
        }
        let mut recovered = dir.journal();
        assert!(!dir.record_path(second).exists());
        assert!(recovered.get(second).is_none());
        assert_eq!(recovered.active_generation("disk"), None);
        assert!(recovered.touch(first, 0).is_err());
        reconcile(&mut recovered, &[], &host, &pool).unwrap();
        host.assert_empty();
        assert_eq!(pool.usage(&recovered), PoolUsage::default());
        assert_eq!(pool.admit(&mut recovered, on_volume(3)).unwrap(), 3);
    }
}

#[test]
fn file_journal_compacts_fifty_finished_generations_and_reopens_at_fifty_one() {
    let dir = Scratch::new();
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = dir.journal();
    for index in 1..=50 {
        let generation = pool.admit(&mut journal, request(index)).unwrap();
        assert_eq!(generation, u64::from(index));
        start(&mut journal, &host, generation);
        journal
            .destroy(generation, |record| host.end(record))
            .unwrap();
    }
    assert!((1..=50).all(|generation| journal.get(generation).is_none()));
    let mut files: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    files.sort();
    assert_eq!(files, ["high_water.json", "journal.lock"]);
    host.assert_empty();
    assert_eq!(pool.usage(&journal), PoolUsage::default());
    drop(journal);
    assert_eq!(pool.admit(&mut dir.journal(), request(51)).unwrap(), 51);
}

#[test]
fn periodic_reconcile_preserves_a_restore_that_startup_would_clean() {
    let dir = Scratch::new();
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = dir.journal();
    let mut schedule = ReconcileSchedule::default();
    let now = Instant::now();
    schedule
        .tick(now, &mut journal, || Ok(Vec::new()), &host, &pool)
        .unwrap();

    let generation = pool.admit(&mut journal, request(1)).unwrap();
    advance_start(&mut journal, &host, generation, &START[..2]);
    assert_eq!(dir.on_disk(generation).state, InstanceState::Restoring);
    let report = schedule
        .tick(
            now + RECONCILE_INTERVAL,
            &mut journal,
            || Ok(vec![request(1).jail]),
            &host,
            &pool,
        )
        .unwrap()
        .unwrap();
    assert_eq!(report.ended_generations, 0, "the restore is in flight");
    assert_eq!(report.ended_orphans, 0, "the restore still owns its jail");
    advance_start(&mut journal, &host, generation, &START[2..]);
    assert_eq!(dir.on_disk(generation).state, InstanceState::Running);
    assert_eq!(host.0.lock().unwrap().jails.len(), 1);
    journal
        .destroy(generation, |record| host.end(record))
        .unwrap();

    let interrupted = pool.admit(&mut journal, request(2)).unwrap();
    advance_start(&mut journal, &host, interrupted, &START[..2]);
    drop(journal);
    let mut recovered = dir.journal();
    assert_eq!(
        recovered.get(interrupted).unwrap().state,
        InstanceState::Restoring
    );
    let report = reconcile(&mut recovered, &[], &host, &pool).unwrap();
    assert_eq!(report.ended_generations, 1);
    assert!(recovered.get(interrupted).is_none());
    host.assert_empty();
    assert_eq!(pool.usage(&recovered), PoolUsage::default());
}

#[test]
fn a_failed_first_tick_never_undoes_a_start_admitted_meanwhile() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    let mut schedule = ReconcileSchedule::default();
    let now = Instant::now();
    assert!(
        schedule
            .tick(
                now,
                &mut journal,
                || Err(LaunchError("inventory unavailable".into())),
                &host,
                &pool,
            )
            .is_err()
    );

    let generation = pool.admit(&mut journal, request(1)).unwrap();
    advance_start(&mut journal, &host, generation, &START[..2]);
    let report = schedule
        .tick(
            now + Duration::from_secs(1),
            &mut journal,
            || Ok(vec![request(1).jail]),
            &host,
            &pool,
        )
        .unwrap()
        .unwrap();
    assert_eq!(report, Default::default());
    advance_start(&mut journal, &host, generation, &START[2..]);
    assert_eq!(
        journal.get(generation).unwrap().state,
        InstanceState::Running
    );
}

#[test]
fn first_tick_preserves_a_start_admitted_after_explicit_startup_reconcile() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    assert_eq!(
        reconcile(&mut journal, &[], &host, &pool).unwrap(),
        Default::default()
    );

    let generation = pool.admit(&mut journal, request(1)).unwrap();
    advance_start(&mut journal, &host, generation, &START[..2]);
    let mut schedule = ReconcileSchedule::default();
    let report = schedule
        .tick(
            Instant::now(),
            &mut journal,
            || Ok(vec![request(1).jail]),
            &host,
            &pool,
        )
        .unwrap()
        .unwrap();
    assert_eq!(report, Default::default());
    advance_start(&mut journal, &host, generation, &START[2..]);
    assert_eq!(
        journal.get(generation).unwrap().state,
        InstanceState::Running
    );
}

#[test]
fn reconcile_keeps_a_running_jail_and_releases_missing_resources_on_the_periodic_tick() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    let generation = pool.admit(&mut journal, request(1)).unwrap();
    start(&mut journal, &host, generation);

    let mut schedule = ReconcileSchedule::default();
    let now = Instant::now();
    assert!(
        schedule
            .tick(now, &mut journal, || Ok(Vec::new()), &host, &pool)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        pool.usage(&journal).instances,
        1,
        "helper saw the live jail after startup"
    );
    host.end(journal.get(generation).unwrap()).unwrap();
    assert!(
        schedule
            .tick(
                now + RECONCILE_INTERVAL / 2,
                &mut journal,
                || panic!("not due"),
                &host,
                &pool
            )
            .unwrap()
            .is_none()
    );
    let sweep = schedule
        .tick(
            now + RECONCILE_INTERVAL,
            &mut journal,
            || Ok(vec![request(1).jail]),
            &host,
            &pool,
        )
        .unwrap()
        .unwrap();
    assert_eq!(sweep.ended_generations, 1);
    assert_eq!(pool.usage(&journal), PoolUsage::default());
}

#[test]
fn periodic_reconcile_keeps_an_in_flight_drain_and_retries_failed_steps() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    let mut schedule = ReconcileSchedule::default();
    let now = Instant::now();
    schedule
        .tick(now, &mut journal, || Ok(Vec::new()), &host, &pool)
        .unwrap();

    let draining = pool.admit(&mut journal, request(1)).unwrap();
    start(&mut journal, &host, draining);
    journal
        .advance(draining, InstanceState::Draining, |_| Ok(()))
        .unwrap();
    let failed_start = pool.admit(&mut journal, request(2)).unwrap();
    advance_start(&mut journal, &host, failed_start, &START[..2]);
    assert!(
        journal
            .advance::<()>(failed_start, InstanceState::Identifying, |_| {
                Err(LaunchError("identity step failed".into()))
            })
            .is_err()
    );
    let failed_drain = pool.admit(&mut journal, request(3)).unwrap();
    start(&mut journal, &host, failed_drain);
    assert!(
        journal
            .advance::<()>(failed_drain, InstanceState::Draining, |_| {
                Err(LaunchError("router step failed".into()))
            })
            .is_err()
    );

    let report = schedule
        .tick(
            now + RECONCILE_INTERVAL,
            &mut journal,
            || Ok(Vec::new()),
            &host,
            &pool,
        )
        .unwrap()
        .unwrap();
    assert_eq!(report.ended_generations, 2);
    assert_eq!(report.ended_orphans, 0);
    assert!(journal.get(failed_start).is_none());
    assert!(journal.get(failed_drain).is_none());
    assert_eq!(
        journal.get(draining).unwrap().state,
        InstanceState::Draining
    );
    drain_instance(&mut journal, draining, None, None, |record| {
        host.end(record)
    })
    .unwrap();
    host.assert_empty();
}

#[test]
fn journal_write_failure_prevents_the_effect() {
    #[derive(Default)]
    struct FailsAfterReserve(MemoryJournalStore);
    impl JournalStore for FailsAfterReserve {
        fn load(&mut self) -> io::Result<Vec<JournalRecord>> {
            self.0.load()
        }
        fn save(&mut self, record: &JournalRecord) -> io::Result<()> {
            if record.state == InstanceState::Reserved {
                self.0.save(record)
            } else {
                Err(io::Error::other("injected fsync failure"))
            }
        }

        fn load_checkpoint(&mut self) -> io::Result<JournalCheckpoint> {
            self.0.load_checkpoint()
        }

        fn compact(
            &mut self,
            checkpoint: &JournalCheckpoint,
            gone: &BTreeSet<u64>,
        ) -> io::Result<()> {
            self.0.compact(checkpoint, gone)
        }
    }
    let pool = pool(budget());
    let mut journal = Journal::open(FailsAfterReserve::default()).unwrap();
    let generation = pool.admit(&mut journal, request(1)).unwrap();
    let result = journal.advance::<()>(generation, InstanceState::Creating, |_| {
        panic!("no durable intent")
    });
    assert!(result.unwrap_err().0.contains("injected fsync failure"));
    assert_eq!(
        journal.get(generation).unwrap().state,
        InstanceState::Reserved
    );
    assert!(
        journal
            .destroy(generation, |_| panic!("journal must be reopened"))
            .is_err()
    );
}

#[test]
fn over_budget_admission_has_no_partial_reservations() {
    for (limit, dimension) in [
        (
            PoolBudget {
                max_instances: 1,
                ..budget()
            },
            "instance",
        ),
        (
            PoolBudget {
                max_cpu: 1000,
                ..budget()
            },
            "CPU",
        ),
        (
            PoolBudget {
                max_memory_mib: 128,
                ..budget()
            },
            "memory",
        ),
    ] {
        let host = Host::default();
        let pool = pool(limit);
        let dir = Scratch::new();
        let mut journal = dir.journal();
        let first = pool.admit(&mut journal, request(1)).unwrap();
        let before = pool.usage(&journal);
        let refusal = pool.admit(&mut journal, request(2)).expect_err(dimension);
        assert!(refusal.0.contains(dimension));
        assert_eq!(pool.usage(&journal), before);
        assert_eq!(journal.active_records().count(), 1);
        assert_eq!(dir.on_disk(first).state, InstanceState::Reserved);
        assert!(!dir.0.join("2.json").exists());
        host.assert_empty();
    }
}

#[test]
fn pool_slot_ceiling_is_bounded_by_helper_subnet_and_budget() {
    let mut limit = budget();
    limit.max_slots = u32::MAX;
    let wide = PoolAdmission::new(POOL, limit, Subnet::parse("10.2.0.0/16").unwrap()).unwrap();
    assert_eq!(wide.slot_ceiling(), POOL_USERS);
    let narrow = PoolAdmission::new(POOL, limit, Subnet::parse("10.2.0.0/28").unwrap()).unwrap();
    assert_eq!(narrow.slot_ceiling(), 4);
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    for index in 0..4 {
        let generation = narrow.admit(&mut journal, request(index)).unwrap();
        assert_eq!(journal.get(generation).unwrap().slot, Some(index));
    }
    assert!(
        narrow
            .admit(&mut journal, request(4))
            .unwrap_err()
            .0
            .contains("slot")
    );
    assert_eq!(
        pool(PoolBudget {
            max_slots: 1,
            ..limit
        })
        .slot_ceiling(),
        1
    );
}

#[test]
fn pool_burst_returns_to_zero_and_enforces_idle_and_lifetime() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    assert_eq!(pool.usage(&journal), PoolUsage::default());
    let generations: Vec<_> = (0..16)
        .map(|index| {
            let generation = pool.admit(&mut journal, request(index)).unwrap();
            start(&mut journal, &host, generation);
            generation
        })
        .collect();
    assert_eq!(host.0.lock().unwrap().jails.len(), 16);
    assert_eq!(
        pool.usage(&journal),
        PoolUsage {
            instances: 16,
            slots: 16,
            cpu_milli: 16_000,
            memory_mib: 2048
        }
    );
    let last = *generations.last().unwrap();
    let now = journal.get(last).unwrap().last_active_at_s;
    journal.touch(last, now + 30).unwrap();
    drain_expired(
        &mut journal,
        &pool,
        now + 60,
        None,
        Duration::ZERO,
        |record| host.end(record),
    )
    .unwrap();
    assert_eq!(pool.usage(&journal).instances, 1);

    // A touch within the idle window cannot prolong the maximum lifetime.
    let lifetime = journal.get(last).unwrap().created_at_s + 3600;
    journal.touch(last, lifetime - 1).unwrap();
    drain_expired(
        &mut journal,
        &pool,
        lifetime,
        None,
        Duration::ZERO,
        |record| host.end(record),
    )
    .unwrap();
    host.assert_empty();
    assert_eq!(pool.usage(&journal), PoolUsage::default());
}

#[test]
fn drain_journals_before_router_and_destroy_and_waits_for_streams() {
    struct Router<'a> {
        dir: &'a Scratch,
        events: RefCell<Vec<&'static str>>,
        streams: Cell<u64>,
    }
    impl DrainRouter for Router<'_> {
        fn set_weight(&self, record: &JournalRecord, weight: u32) -> Result<(), LaunchError> {
            assert_eq!(
                self.dir.on_disk(record.generation).state,
                InstanceState::Draining
            );
            assert_eq!(weight, 0);
            self.events.borrow_mut().push("weight zero");
            Ok(())
        }
        fn active_streams(&self, _: &JournalRecord) -> Result<u64, LaunchError> {
            self.events.borrow_mut().push("poll streams");
            Ok(self.streams.replace(0))
        }
    }
    let host = Host::default();
    let pool = pool(budget());
    let dir = Scratch::new();
    let router = Router {
        dir: &dir,
        events: RefCell::new(Vec::new()),
        streams: Cell::new(1),
    };
    let mut journal = dir.journal();
    let generation = pool.admit(&mut journal, request(1)).unwrap();
    start(&mut journal, &host, generation);
    drain_instance(&mut journal, generation, Some(&router), None, |record| {
        assert_eq!(dir.on_disk(generation).state, InstanceState::Destroying);
        router.events.borrow_mut().push("destroy");
        host.end(record)
    })
    .unwrap();
    assert_eq!(
        router.events.into_inner(),
        ["weight zero", "poll streams", "poll streams", "destroy"]
    );
    assert!(!dir.record_path(generation).exists());
    host.assert_empty();
}

#[test]
fn host_drain_destroys_restoring_instances_before_waiting_for_streams() {
    struct Router<'a> {
        host: &'a Host,
    }
    impl DrainRouter for Router<'_> {
        fn set_weight(&self, record: &JournalRecord, weight: u32) -> Result<(), LaunchError> {
            assert_eq!(record.instance_id, "vm-1");
            assert_eq!(weight, 0);
            Ok(())
        }

        fn active_streams(&self, record: &JournalRecord) -> Result<u64, LaunchError> {
            assert_eq!(record.instance_id, "vm-1");
            assert!(
                !self
                    .host
                    .0
                    .lock()
                    .unwrap()
                    .jails
                    .contains_key(&request(2).jail),
                "the restore is gone before waiting on the running instance"
            );
            Ok(0)
        }
    }

    let dir = Scratch::new();
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = dir.journal();
    let running = pool.admit(&mut journal, request(1)).unwrap();
    start(&mut journal, &host, running);
    let restoring = pool.admit(&mut journal, request(2)).unwrap();
    advance_start(&mut journal, &host, restoring, &START[..2]);
    assert_eq!(host.0.lock().unwrap().jails.len(), 2);

    drain_host(
        &mut journal,
        Some(&Router { host: &host }),
        SERVICE_DRAIN_TIMEOUT,
        |record| {
            assert_eq!(
                dir.on_disk(record.generation).state,
                InstanceState::Destroying
            );
            host.end(record)
        },
    )
    .unwrap();
    host.assert_empty();
    assert!(journal.get(restoring).is_none());
    assert_eq!(pool.usage(&journal), PoolUsage::default());
}

#[test]
fn host_drain_stops_admission_and_cleans_other_jails_after_a_failure() {
    let host = Host::default();
    let pool = pool(budget());
    let mut journal = Journal::open(MemoryJournalStore::default()).unwrap();
    for index in [1, 2] {
        let generation = pool.admit(&mut journal, request(index)).unwrap();
        start(&mut journal, &host, generation);
    }
    host.0.lock().unwrap().fail_end_once = true;
    assert!(
        drain_host(&mut journal, None, Duration::ZERO, |record| host
            .end(record))
        .is_err()
    );
    assert_eq!(pool.usage(&journal).instances, 1);
    assert!(pool.admit(&mut journal, request(3)).is_err());
    drain_host(&mut journal, None, Duration::ZERO, |record| {
        host.end(record)
    })
    .unwrap();
    host.assert_empty();
    assert_eq!(pool.usage(&journal), PoolUsage::default());
}
