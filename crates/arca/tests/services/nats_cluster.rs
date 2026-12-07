//! The shipped JetStream cluster template against a fake nats-server.
#![forbid(unsafe_code)]

use super::nats::{Ran, load, run_template_in, shells};
use super::*;

const ROUTES: &str = "192.0.2.2:6222,[2001:db8::3]:6222,node-d.example.test:6222";

fn fixture_password() -> String {
    ["Synthetic0", "Cluster.password", "_with~safe-chars"].concat()
}

fn required_env(password: &str) -> [(&str, &str); 4] {
    [
        ("NATS_CLUSTER_PASSWORD", password),
        ("NATS_CLUSTER_ROUTES", ROUTES),
        ("NATS_CLUSTER_NAME", "fabric"),
        ("NATS_SERVER_NAME", "bus-1"),
    ]
}

fn run(shell: &[&str], overrides: &[(&str, &str)]) -> Ran {
    let password = fixture_password();
    let mut env = required_env(&password).to_vec();
    env.extend_from_slice(overrides);
    run_template_in("nats-cluster", shell, &env)
}

#[test]
fn cluster_template_pins_nats_and_exposes_only_the_routes_on_a_private_host_address() {
    let template = load("nats-cluster");
    assert_eq!(template.name, "nats-cluster");
    assert_eq!(template.kind, "oci");
    assert_eq!(template.image, "docker.io/library/nats");
    assert_eq!(
        template.digest.as_deref(),
        Some("sha256:311da47e2f31c26e99c623cd78d486a1e8ab039c49b32652770bb91a4f70512e")
    );
    let nats = load("nats");
    assert_eq!(template.digest, nats.digest);
    assert_eq!(template.ports, [4222, 6222, 8222]);
    assert_eq!(template.health.unwrap().port, 4222);
    assert_eq!(
        template.private_port,
        Some(service::PrivatePort { port: 6222 })
    );
    assert!(!template.publishable && template.lan.is_none());
    assert_eq!(template.provides, nats.provides);
    let volume = template.data.unwrap();
    assert_eq!(
        (
            volume.path.as_str(),
            volume.size.as_deref(),
            volume.uid,
            volume.gid
        ),
        ("/data", Some("10GiB"), Some(0), Some(0))
    );
    let required: Vec<_> = template
        .secrets
        .iter()
        .filter(|key| !template.optional_secrets.contains(key))
        .map(String::as_str)
        .collect();
    assert_eq!(
        required,
        [
            "NATS_CLUSTER_PASSWORD",
            "NATS_CLUSTER_ROUTES",
            "NATS_CLUSTER_NAME",
            "NATS_SERVER_NAME",
        ]
    );
    assert!(template.generate.is_empty());
    for key in &template.secrets {
        assert_eq!(template.env[key], format!("{{{{secret:{key}}}}}"));
    }
}

#[test]
fn every_required_secret_gates_start_and_the_optional_secrets_can_be_unset() {
    let template = load("nats-cluster");
    let scratch = common::Scratch::new("nats-cluster-secrets");
    let secrets = scratch.path("secrets");
    let owner = "service-bus-1";
    let password = fixture_password();
    let required = required_env(&password);
    let environment = || {
        service::environment(
            &template,
            owner,
            "bus-1",
            "192.0.2.50",
            "192.0.2.1",
            &secrets,
        )
        .expect("render the cluster environment")
    };
    let stopped_reason = || service::template_stopped_reason(&template, owner, &secrets);
    let secret_file = |key| service::secret_file(&secrets, owner, key).unwrap();
    for (key, value) in required {
        service::write_secret(&secret_file(key), value).unwrap();
    }
    for (key, value) in required {
        let file = secret_file(key);
        fs::remove_file(&file).unwrap();
        let (env, ready) = environment();
        assert!(!ready, "start gated on {key}");
        assert!(!env.contains_key(key));
        assert_eq!(
            stopped_reason(),
            Some(format!(
                "its template needs the secret {key}, which is not set yet"
            ))
        );
        service::write_secret(&file, value).unwrap();
    }

    let (env, ready) = environment();
    assert!(ready);
    assert_eq!(stopped_reason(), None);
    assert_eq!(
        env,
        std::collections::BTreeMap::from(
            required.map(|(key, _)| (key.to_owned(), service::secret_reference(owner, key)))
        )
    );
    for shell in shells() {
        let ran = run_template_in("nats-cluster", &shell, &required);
        assert_eq!(ran.code, Some(0), "{shell:?}: {}", ran.err);
        assert!(ran.server_args.is_some());
        let conf = ran.conf.unwrap();
        assert!(conf.contains(r#"server_tags: ["role:storage"]"#));
        assert!(conf.contains(r#"domain: "fabric""#));
        assert!(conf.contains("no_advertise: true"));
    }
}

#[test]
fn storage_config_is_private_and_renders_each_route_with_the_shared_login() {
    let password = fixture_password();
    for shell in shells() {
        let ran = run(&shell, &[("NATS_CELL", "cell-a")]);
        assert_eq!(ran.code, Some(0), "{shell:?}");
        assert!(!ran.out.contains(&password) && !ran.err.contains(&password));
        assert!(ran.store_made && !ran.used_a_decoy);
        assert!(ran.server_args.as_deref().unwrap().starts_with("-c\n"));
        assert_eq!(ran.conf_mode, Some(0o600));
        let conf = ran.conf.unwrap();
        for line in [
            r#"server_name: "bus-1""#,
            r#"http: "0.0.0.0:8222""#,
            r#"server_tags: ["role:storage", "cell:cell-a"]"#,
            r#"domain: "fabric""#,
            "max_file_store: 8589934592",
            "sync_interval: always",
            r#"name: "fabric""#,
            r#"listen: "0.0.0.0:6222""#,
            "no_advertise: true",
        ] {
            assert!(conf.contains(line), "{line}");
        }
        let login = ["cluster", &password].join(":");
        let expected: Vec<_> = ROUTES
            .split(',')
            .map(|peer| format!("\"nats-route://{login}@{peer}\""))
            .collect();
        let actual: Vec<_> = conf
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("\"nats-route://"))
            .map(|line| line.trim_end_matches(','))
            .collect();
        assert_eq!(actual.len(), expected.len());
        assert!(
            actual
                .iter()
                .zip(expected)
                .all(|(actual, expected)| actual == &expected)
        );
    }
}

#[test]
fn witness_has_a_small_store_and_can_advertise_a_private_route_endpoint() {
    let password = fixture_password();
    for shell in shells() {
        let ran = run(
            &shell,
            &[
                ("NATS_NODE_ROLE", "witness"),
                ("NATS_JETSTREAM_DOMAIN", "shared-domain"),
                ("NATS_CLUSTER_ADVERTISE", "[2001:db8::1]:6222"),
            ],
        );
        assert_eq!(ran.code, Some(0));
        assert!(!ran.out.contains(&password) && !ran.err.contains(&password));
        let conf = ran.conf.unwrap();
        assert!(conf.contains(r#"server_tags: ["role:witness"]"#));
        assert!(conf.contains("max_file_store: 67108864"));
        assert!(conf.contains(r#"domain: "shared-domain""#));
        assert!(conf.contains(r#"advertise: "[2001:db8::1]:6222""#));
        assert!(!conf.contains("no_advertise"));
    }
}

#[test]
fn invalid_cluster_inputs_never_start_the_server_or_write_a_config() {
    let password = fixture_password();
    let long_label = "a".repeat(64);
    let long_cell = "a".repeat(33);
    let invalid_passwords = [
        ["password", "with spaces"].join(" "),
        ["bad", "value"].join("@"),
    ];
    let too_many = (1..=17)
        .map(|index| format!("node-{index}.example.test:6222"))
        .collect::<Vec<_>>()
        .join(",");
    let invalid_routes = [
        "",
        ",node:6222",
        "node:6222,",
        "node:6222,,peer:6222",
        "node:6222, peer:6222",
        "node:6222,\npeer:6222",
        "node:6222\"",
        "node:6222'",
        "node:6222\\",
        "node:0",
        "node:65536",
        "node:04222",
        "node:+6222",
        "user@node:6222",
        "node:6222/path",
        "999.0.0.1:6222",
        "192.0.2.01:6222",
        "node..example.test:6222",
        "-node:6222",
        "node-:6222",
        "node.example.test.:6222",
        "[2001:::1]:6222",
        "[2001:db8::xyz]:6222",
        "[1:2:3:4:5:6:7:8::]:6222",
        "2001:db8::2:6222",
        "[2001:db8::1%net]:6222",
        "node:6222,NODE:6222",
        "[2001:0db8::3]:6222,[2001:db8:0:0:0:0:0:3]:6222",
        &too_many,
    ];
    let invalid_labels = [
        ("NATS_CLUSTER_NAME", ""),
        ("NATS_CLUSTER_NAME", &long_label),
        ("NATS_CLUSTER_NAME", "-bad"),
        ("NATS_SERVER_NAME", ""),
        ("NATS_SERVER_NAME", "bus-1\ncluster: evil"),
        ("NATS_JETSTREAM_DOMAIN", "a.example.test"),
        ("NATS_CLUSTER_PASSWORD", ""),
        ("NATS_CLUSTER_PASSWORD", &invalid_passwords[0]),
        ("NATS_CLUSTER_PASSWORD", &invalid_passwords[1]),
        ("NATS_NODE_ROLE", "logger"),
        ("NATS_NODE_ROLE", ""),
        ("NATS_CELL", &long_cell),
        ("NATS_CELL", "Cell-A"),
        ("NATS_CLUSTER_ADVERTISE", "node:6222,peer:6222"),
        ("NATS_CLUSTER_ADVERTISE", "node:6222\n"),
        ("NATS_CLUSTER_ADVERTISE", "[2001:::3]:6222"),
    ];
    for shell in shells() {
        for (key, value) in invalid_labels.into_iter().chain(
            invalid_routes
                .into_iter()
                .map(|route| ("NATS_CLUSTER_ROUTES", route)),
        ) {
            let ran = run(&shell, &[(key, value)]);
            assert_eq!(ran.code, Some(64), "{shell:?} {key}");
            assert!(ran.err.contains(key));
            assert!(!ran.out.contains(&password) && !ran.err.contains(&password));
            assert!(ran.conf.is_none() && ran.server_args.is_none() && !ran.store_made);
        }
    }
}

#[test]
fn cluster_routes_and_advertise_reject_wildcard_and_loopback_endpoints() {
    let endpoints = [
        "0.0.0.0:6222",
        "[::]:6222",
        "[::ffff:0.0.0.0]:6222",
        "[::ffff:0:0]:6222",
        "[0:0:0:0:0:FFFF:0:0]:6222",
        "127.0.0.1:6222",
        "127.255.255.255:6222",
        "[::1]:6222",
        "[0:0:0:0:0:0:0:0001]:6222",
        "[::ffff:127.2.3.4]:6222",
        "[::ffff:7f00:0]:6222",
        "[::FFFF:7FFF:FFFF]:6222",
        "LocalHost:6222",
        "node.LocalHost:6222",
    ];
    for shell in shells() {
        for key in ["NATS_CLUSTER_ROUTES", "NATS_CLUSTER_ADVERTISE"] {
            for endpoint in endpoints {
                let ran = run(&shell, &[(key, endpoint)]);
                assert_eq!(ran.code, Some(64), "{shell:?} {key}={endpoint}");
                assert!(ran.err.contains(key));
                assert!(ran.conf.is_none() && ran.server_args.is_none() && !ran.store_made);
            }
        }
    }
}

#[test]
fn mapped_ipv6_matches_native_ipv4_when_checking_route_duplicates() {
    for shell in shells() {
        for mapped in ["[::ffff:192.0.2.2]:6222", "[0:0:0:0:0:FFFF:C000:0202]:6222"] {
            let routes = format!("192.0.2.2:6222,{mapped}");
            let ran = run(&shell, &[("NATS_CLUSTER_ROUTES", &routes)]);
            assert_eq!(ran.code, Some(64), "{shell:?} {routes}");
            assert!(ran.err.contains("NATS_CLUSTER_ROUTES"));
            assert!(ran.conf.is_none() && ran.server_args.is_none() && !ran.store_made);

            let routes = format!("192.0.2.2:4222,{mapped}");
            let ran = run(
                &shell,
                &[
                    ("NATS_CLUSTER_ROUTES", &routes),
                    ("NATS_CLUSTER_ADVERTISE", mapped),
                ],
            );
            assert_eq!(ran.code, Some(0), "{shell:?} {routes}: {}", ran.err);
            assert!(
                ran.conf
                    .unwrap()
                    .contains(&format!("advertise: \"{mapped}\""))
            );
        }
    }
}

#[test]
fn route_limits_accept_one_and_sixteen_valid_peers() {
    let sixteen = (1..=16)
        .map(|i| format!("node-{i}.example.test:65535"))
        .collect::<Vec<_>>()
        .join(",");
    for shell in shells() {
        for (routes, count) in [("[::ffff:192.0.2.2]:1", 1), (&sixteen, 16)] {
            let ran = run(&shell, &[("NATS_CLUSTER_ROUTES", routes)]);
            assert_eq!(ran.code, Some(0), "{shell:?}");
            assert_eq!(ran.conf.unwrap().matches("nats-route://").count(), count);
        }
    }
}
