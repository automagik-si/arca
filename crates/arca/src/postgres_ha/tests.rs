use std::{fs, path::PathBuf};

use arca_link::State;
use arca_witness::{LeaseStore, Request, Response};

use super::*;

struct Group {
    scratch: PathBuf,
    lease: SignedLease,
    prior_node: String,
    other_node: String,
}

impl Group {
    fn new() -> Self {
        // A random directory, without needing a new test dependency.
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).unwrap();
        let scratch = std::env::temp_dir().join(format!(
            "arca-postgres-ha-{:032x}",
            u128::from_ne_bytes(bytes)
        ));
        let identity = |name: &str| State::new(scratch.join(name)).unwrap();
        let witness = LeaseStore::open(identity("witness")).unwrap();
        let holder = identity("holder").secret().unwrap().public();
        let prior_node = identity("prior").secret().unwrap().public().to_string();
        let other_node = identity("other").secret().unwrap().public().to_string();
        let response = witness.handle(
            holder,
            Request::Claim {
                cluster_id: "test-cluster".into(),
                resource_id: "postgres/group".into(),
                expected_epoch: 0,
                holder_node_id: None,
                fence_target_node_id: Some(prior_node.clone()),
                ttl_ms: 10_000,
                request_id: None,
            },
        );
        let Response::Granted { lease, .. } = response else {
            panic!("expected a genuine lease, got {response:?}");
        };
        Self {
            scratch,
            lease,
            prior_node,
            other_node,
        }
    }

    fn policy(&self) -> PromotionPolicy<'_> {
        PromotionPolicy {
            witness_node_id: &self.lease.witness_node_id,
            cluster_id: "test-cluster",
            resource_id: "postgres/group",
            this_node_id: &self.lease.holder_node_id,
        }
    }

    fn proof(&self) -> FencedLease<'_> {
        FencedLease {
            lease: &self.lease,
            now_ms: self.lease.issued_at_ms + 1,
            last_observed_epoch: 0,
            fence_confirmed: true,
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.scratch);
    }
}

#[test]
fn promotion_requires_a_fresh_witness_grant_and_a_confirmed_fence() {
    let g = Group::new();
    let promote = |proof| g.policy().verify_and_plan_promote(&g.prior_node, proof);
    let plan = promote(g.proof()).unwrap();
    assert_eq!(
        plan.command(),
        ["pg_ctl", "promote", "-D", "/var/lib/autopg/data/pgdata"]
    );
    assert_eq!(plan.epoch(), g.lease.epoch);

    let mut tampered = g.lease.clone();
    tampered.epoch += 1;
    assert_eq!(
        promote(FencedLease {
            lease: &tampered,
            ..g.proof()
        }),
        Err(Error::Lease(VerifyError::InvalidSignature))
    );
    for (policy, error) in [
        (
            PromotionPolicy {
                witness_node_id: &g.other_node,
                ..g.policy()
            },
            Error::Lease(VerifyError::UnexpectedWitness),
        ),
        (
            PromotionPolicy {
                this_node_id: &g.other_node,
                ..g.policy()
            },
            Error::WrongHolder,
        ),
        (
            PromotionPolicy {
                resource_id: "postgres/other",
                ..g.policy()
            },
            Error::WrongGroup,
        ),
        (
            PromotionPolicy {
                cluster_id: "other-cluster",
                ..g.policy()
            },
            Error::WrongGroup,
        ),
    ] {
        assert_eq!(
            policy.verify_and_plan_promote(&g.prior_node, g.proof()),
            Err(error)
        );
    }
    for last_observed_epoch in [g.lease.epoch, g.lease.epoch + 1] {
        assert_eq!(
            promote(FencedLease {
                last_observed_epoch,
                ..g.proof()
            }),
            Err(Error::StaleEpoch)
        );
    }
    for now_ms in [
        g.lease.issued_at_ms - 1,
        g.lease.issued_at_ms + g.lease.ttl_ms,
    ] {
        assert_eq!(
            promote(FencedLease {
                now_ms,
                ..g.proof()
            }),
            Err(Error::LeaseTime)
        );
    }
    assert_eq!(
        g.policy().verify_and_plan_promote(&g.other_node, g.proof()),
        Err(Error::WrongFenceTarget)
    );
    assert_eq!(
        promote(FencedLease {
            fence_confirmed: false,
            ..g.proof()
        }),
        Err(Error::FenceUnconfirmed)
    );
}

#[test]
fn standby_release_waits_for_timeout_and_fences_the_named_peer() {
    let g = Group::new();
    let controller = StandbyFailoverController::default();
    assert_eq!(
        controller.synchronous_commit(),
        SynchronousCommit::RemoteWrite
    );
    assert!(matches!(
        StandbyFailoverController::new(Duration::from_millis(999), SynchronousCommit::On),
        Err(Error::InvalidFailoverTimeout)
    ));
    assert_eq!(
        StandbyFailoverController::new(Duration::from_secs(1), SynchronousCommit::RemoteApply)
            .unwrap()
            .synchronous_commit()
            .as_postgres_setting(),
        "remote_apply"
    );

    let release = |proof, seconds, node_id, application_name, names: &[&str]| {
        controller.plan_standby_release(
            &g.policy(),
            proof,
            OfflineStandby {
                node_id,
                application_name,
                offline_for: Duration::from_secs(seconds),
            },
            names,
        )
    };
    let names = ["standby_a", "standby-b"];
    assert_eq!(
        release(g.proof(), 14, &g.prior_node, "standby_a", &names),
        Ok(None)
    );
    assert_eq!(
        release(
            FencedLease {
                fence_confirmed: false,
                ..g.proof()
            },
            15,
            &g.prior_node,
            "standby_a",
            &names
        ),
        Err(Error::FenceUnconfirmed)
    );
    assert_eq!(
        release(g.proof(), 15, &g.other_node, "standby_a", &names),
        Err(Error::WrongFenceTarget)
    );
    let narrow = release(g.proof(), 15, &g.prior_node, "standby_a", &names)
        .unwrap()
        .unwrap();
    assert_eq!(narrow.epoch(), g.lease.epoch);
    assert_eq!(
        narrow.statements,
        [
            "ALTER SYSTEM SET synchronous_standby_names = '\"standby-b\"';",
            "SELECT pg_reload_conf();",
        ]
    );
    let clear = release(g.proof(), 16, &g.prior_node, "standby_a", &names[..1])
        .unwrap()
        .unwrap();
    assert_eq!(
        clear.statements,
        [
            "ALTER SYSTEM RESET synchronous_standby_names;",
            "SELECT pg_reload_conf();",
        ]
    );
    assert_eq!(
        release(g.proof(), 16, &g.prior_node, "standby_c", &names),
        Ok(None)
    );
    assert_eq!(
        release(
            g.proof(),
            16,
            &g.prior_node,
            "standby_a",
            &["standby_a", "b'; RESET ALL; --"]
        ),
        Err(Error::InvalidStandbyName)
    );
}

#[test]
fn standby_restore_requires_streaming_and_known_lag_within_threshold() {
    let controller = StandbyFailoverController::default();
    for (streaming, lag) in [(false, Some(0)), (true, None), (true, Some(101))] {
        assert_eq!(
            controller.plan_standby_restore(&["standby-b"], "standby_a", streaming, lag, 100),
            Ok(None)
        );
    }
    assert_eq!(
        controller
            .plan_standby_restore(&["standby-b"], "standby_a", true, Some(100), 100)
            .unwrap()
            .unwrap()
            .statements,
        [
            "ALTER SYSTEM SET synchronous_standby_names = '\"standby-b\",\"standby_a\"';",
            "SELECT pg_reload_conf();",
        ]
    );
    assert_eq!(
        controller
            .plan_standby_restore(&[], "standby_a", true, Some(0), 0)
            .unwrap()
            .unwrap()
            .statements,
        [
            "ALTER SYSTEM SET synchronous_standby_names = '\"standby_a\"';",
            "SELECT pg_reload_conf();",
        ]
    );
    assert_eq!(
        controller.plan_standby_restore(&["standby_a"], "standby_a", true, Some(0), 0),
        Ok(None)
    );
    for name in [
        "",
        "*",
        "mixedCase",
        "a,other",
        "b'; SELECT 1; --",
        "a\n",
        &"a".repeat(64),
    ] {
        assert_eq!(
            controller.plan_standby_restore(&[], name, true, Some(0), 0),
            Err(Error::InvalidStandbyName)
        );
    }
}

#[test]
fn pgdog_uses_conservative_routing_and_validated_backends() {
    let replicas = [
        PgDogBackend {
            host: "replica.example",
            port: None,
        },
        PgDogBackend {
            host: "2001:db8::2",
            port: Some(15433),
        },
    ];
    let mut config = PgDogConfig {
        pgdog: None,
        primary: PgDogBackend {
            host: "primary.example",
            port: None,
        },
        replicas: &replicas,
        database: "app",
        pool_size: 16,
    };
    assert_eq!(config.render(), Ok(None));
    config.pgdog = Some(false);
    assert_eq!(config.render(), Ok(None));
    config.pgdog = Some(true);
    assert_eq!(
        config.render().unwrap().unwrap(),
        r#"[general]
port = 5432
default_pool_size = 16
read_write_strategy = "conservative"
read_write_split = "exclude_primary"

[[databases]]
name = "app"
host = "primary.example"
port = 5432
role = "primary"

[[databases]]
name = "app"
host = "replica.example"
port = 5433
role = "replica"

[[databases]]
name = "app"
host = "2001:db8::2"
port = 15433
role = "replica"
"#
    );
    for host in [
        "",
        "-bad.example",
        "bad..example",
        "999.0.0.1",
        "example.com\nport=1",
        "x\"y",
        "host:5432",
    ] {
        config.primary.host = host;
        assert_eq!(config.render(), Err(Error::InvalidPgDogHost));
    }
    config.primary.host = "192.0.2.4";
    config.primary.port = Some(0);
    assert_eq!(config.render(), Err(Error::InvalidPgDogPort));
    config.primary.port = Some(5432);
    config.database = "app\"\n[general]";
    assert_eq!(config.render(), Err(Error::InvalidPgDogDatabase));
    config.database = "app";
    config.pool_size = 1001;
    assert_eq!(config.render(), Err(Error::InvalidPgDogPoolSize));
    config.pool_size = 10;
    config.replicas = &[];
    assert_eq!(config.render(), Err(Error::MissingPgDogReplica));
}
