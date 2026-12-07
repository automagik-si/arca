//! The shipped Garage scratch image and its native configuration.
#![forbid(unsafe_code)]

use super::nats::load;
use super::*;

const REQUIRED: [&str; 3] = [
    "GARAGE_RPC_SECRET",
    "GARAGE_ADMIN_TOKEN",
    "GARAGE_RPC_PUBLIC_ADDR",
];

#[test]
fn garage_template_pins_the_static_binary_and_publishes_only_mesh_rpc() {
    let template = load("garage");
    assert_eq!(template.kind, "oci");
    assert_eq!(template.image, "docker.io/dxflrs/garage");
    assert_eq!(
        template.digest.as_deref(),
        Some("sha256:4b5a318fc9fe2fbec5d3af590eeafe05d83492e6411266fa0b9e215c20264013")
    );
    assert_eq!(
        template.entrypoint,
        Some(vec![json!("/garage"), json!("server")])
    );
    assert_eq!(template.ports, [3900, 3901, 3903]);
    assert_eq!(template.health.unwrap().port, 3900);
    assert_eq!(
        template.private_port,
        Some(service::PrivatePort { port: 3901 })
    );
    assert!(!template.publishable && template.lan.is_none());
    assert_eq!(
        template.provides.unwrap()["env"]["S3_ENDPOINT"],
        "http://{{host}}:{{port}}"
    );
    let data = template.data.unwrap();
    assert_eq!(
        (data.path.as_str(), data.uid, data.gid, data.size.as_deref()),
        ("/data", Some(0), Some(0), Some("50GiB"))
    );
    assert_eq!(template.optional_secrets, ["GARAGE_BOOTSTRAP_PEERS"]);
    assert_eq!(
        template
            .secrets
            .iter()
            .filter(|key| !template.optional_secrets.contains(key))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        REQUIRED
    );
}

#[test]
fn garage_waits_for_each_required_secret_and_allows_an_unconfigured_seed() {
    let template = load("garage");
    let scratch = common::Scratch::new("garage-secrets");
    let secrets = scratch.path("secrets");
    let owner = "service-objects";
    let values = [
        "ab".repeat(32),
        ["test", "token"].join("-"),
        "node-a.example.test:3901".into(),
    ];
    let environment = || {
        service::environment(
            &template,
            owner,
            "objects",
            "192.0.2.50",
            "192.0.2.1",
            &secrets,
        )
        .unwrap()
    };
    let stopped = || service::template_stopped_reason(&template, owner, &secrets);
    for (key, value) in REQUIRED.into_iter().zip(&values) {
        service::write_secret(&service::secret_file(&secrets, owner, key).unwrap(), value).unwrap();
    }
    for (key, value) in REQUIRED.into_iter().zip(&values) {
        let file = service::secret_file(&secrets, owner, key).unwrap();
        fs::remove_file(&file).unwrap();
        let (env, ready) = environment();
        assert!(!ready && !env.contains_key(key), "{key}");
        assert_eq!(
            stopped(),
            Some(format!(
                "its template needs the secret {key}, which is not set yet"
            ))
        );
        service::write_secret(&file, value).unwrap();
    }
    let (env, ready) = environment();
    assert!(ready);
    assert_eq!(stopped(), None);
    for key in REQUIRED {
        assert_eq!(env[key], service::secret_reference(owner, key));
    }
    assert_eq!(env["GARAGE_REPLICATION_FACTOR"], "2");
    assert_eq!(env["GARAGE_S3_API_S3_REGION"], "garage");
    assert!(!env.contains_key("GARAGE_BOOTSTRAP_PEERS"));
}
