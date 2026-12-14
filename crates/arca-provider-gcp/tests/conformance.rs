#![forbid(unsafe_code)]
mod support;
use arca_plugin_host::{
    discovery::Verified,
    rpc::{Policy, Reply, Session},
};
use arca_provider::{
    ComputeSourceV1, ManagedServiceV1, ProviderV1,
    registry::{Event, Inventory, Registry},
    wire::*,
};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::Duration,
};
use support::{
    mock::{CANARY, issue},
    *,
};

#[tokio::test]
async fn sealed_provider_discovers_observes_and_quotes() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let c = &f.ctx;
    assert_eq!(p.capabilities().len(), 6);
    let page = p.discover(c, PageQuery::default()).await.unwrap();
    assert!(!page.partial && page.next.is_none());
    assert!(!json!(page).to_string().contains(CANARY));
    let op = Digest::from_hex(page.snapshot.as_str()).unwrap();
    assert!(p.poll(c, op).await.unwrap().complete);
    let count = |kind: &str| {
        page.resources
            .iter()
            .filter(|o| o.key.kind.as_str() == kind)
            .count()
    };
    for (kind, n) in [
        ("gce", 1),
        ("gce-nested", 1),
        ("disk", 2),
        ("network-tag", 2),
        ("firewall", 2),
        ("quota", 8),
        ("accelerator", 2),
        ("reservation", 2),
        ("bucket", 2),
        ("cloud-sql-shared", 2),
        ("sql-user", 4),
        ("sql-database", 4),
        ("cloud-run", 4),
    ] {
        assert_eq!(count(kind), n, "{kind}");
    }
    let vm = page
        .resources
        .iter()
        .find(|r| r.key.kind.as_str() == "gce")
        .unwrap();
    assert_eq!(vm.dependencies.len(), 3);
    let obs = p.observe(c, vm.key.clone()).await.unwrap();
    assert_eq!(obs.revision, vm.revision);
    let sql = page
        .resources
        .iter()
        .find(|r| r.key.kind.as_str() == "cloud-sql-shared")
        .unwrap();
    let graph = p.inventory(c, sql.key.clone()).await.unwrap();
    assert_eq!(graph.resources.len(), 7);
    for child in graph.resources.iter().filter(|r| r.key != sql.key) {
        assert_eq!(child.dependencies, std::slice::from_ref(&sql.key));
        assert!(matches!(child.ownership, Field::Unknown(_)));
    }
    let again = p.discover(c, PageQuery::default()).await.unwrap();
    assert_eq!(again.snapshot, page.snapshot);
    let quotes = p.quote(c, &endpoint()).await.unwrap();
    assert_eq!(quotes.len(), 1);
    let q = &quotes[0];
    assert_eq!(q.tariff.effective_micros(), Ok(1_000_126));
    assert_eq!(q.tariff.currency, id("BRL"));
    assert!(!q.shape.nested && !q.shape.kvm && q.scale.min == 0);
    assert_eq!(q.shape.machine, Machine::Container);
    assert!(f.server.lock().unwrap().cached > 0);
}

#[tokio::test]
async fn run_lists_all_regions_then_observes_a_numbered_service_regionally() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let services: Vec<_> = page
        .resources
        .iter()
        .filter(|o| o.key.kind.as_str() == "cloud-run")
        .collect();
    let regions: Vec<_> = services.iter().map(|o| o.key.region.as_str()).collect();
    assert_eq!(regions, ["test-a", "test-a", "test-b", "test-b"]);
    let service = services[2];
    let observed = p.observe(&f.ctx, service.key.clone()).await.unwrap();
    assert_eq!(observed.revision, service.revision);
    assert_eq!(observed.dependencies, service.dependencies);
    let wildcard = "/v2/projects/sample/locations/-/services";
    let regional = "/v2/projects/sample/locations/test-b/services";
    assert_eq!(
        f.server.lock().unwrap().run_paths,
        [wildcard, wildcard, regional, regional]
    );
}

fn run_key(f: &Fixture, name: &str) -> ResourceKey {
    ResourceKey {
        scope: f.ctx.scope.clone(),
        kind: id("cloud-run"),
        region: id("test-b"),
        external_id: id(&Digest::of(name.as_bytes()).to_hex()),
    }
}

#[tokio::test]
async fn sql_free_run_skips_disabled_sql_even_with_a_sql_backed_sibling() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for fault in ["sql-disabled", "mixed-disabled"] {
        f.server.lock().unwrap().fault = fault;
        let key = run_key(&f, "b");
        let observed = p.observe(&f.ctx, key.clone()).await.unwrap();
        assert_eq!(observed.key, key);
        assert!(observed.dependencies.is_empty());
        assert_eq!(f.server.lock().unwrap().sql_reads, 0);
    }
}

#[tokio::test]
async fn sql_backed_run_requires_sql_to_classify_its_dependency() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let key = run_key(&f, "a");
    for (fault, kind) in [("", "cloud-sql-shared"), ("empty-children", "cloud-sql")] {
        f.server.lock().unwrap().fault = fault;
        let before = f.server.lock().unwrap().sql_reads;
        let observed = p.observe(&f.ctx, key.clone()).await.unwrap();
        assert!(f.server.lock().unwrap().sql_reads > before);
        assert_eq!(observed.dependencies.len(), 1);
        assert_eq!(observed.dependencies[0].kind, id(kind));
    }
    for fault in ["mixed-disabled", "sql-iam", "disabled-child"] {
        f.server.lock().unwrap().fault = fault;
        let before = f.server.lock().unwrap().sql_reads;
        assert_eq!(
            p.observe(&f.ctx, key.clone()).await,
            Err(Failure::Incomplete)
        );
        assert!(f.server.lock().unwrap().sql_reads > before);
    }
}

#[tokio::test]
async fn regional_run_rejects_wrong_region_and_malformed_siblings_after_the_target() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for fault in ["wrong-region", "malformed-sibling"] {
        f.server.lock().unwrap().fault = fault;
        assert_eq!(
            p.observe(&f.ctx, run_key(&f, "a")).await,
            Err(Failure::Incomplete),
            "{fault}"
        );
    }
}

#[tokio::test]
async fn disabled_optional_apis_are_empty_only_during_discovery() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    for (fault, kind) in [
        ("run-disabled", "cloud-run"),
        ("sql-disabled", "cloud-sql-shared"),
        ("disabled-with-dependency", "cloud-run"),
    ] {
        let key = page
            .resources
            .iter()
            .find(|o| o.key.kind.as_str() == kind)
            .unwrap()
            .key
            .clone();
        f.server.lock().unwrap().fault = fault;
        assert_eq!(p.observe(&f.ctx, key).await, Err(Failure::Incomplete));
    }
    for (fault, run_disabled, sql_disabled) in [
        ("run-disabled", true, false),
        ("sql-disabled", false, true),
        ("both-disabled", true, true),
    ] {
        f.server.lock().unwrap().fault = fault;
        let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
        assert!(!page.partial && page.next.is_none());
        let has = |kind| page.resources.iter().any(|o| o.key.kind.as_str() == kind);
        assert!(has("disk"));
        assert_eq!(has("cloud-run"), !run_disabled);
        assert_eq!(has("cloud-sql-shared"), !sql_disabled);
    }
}

#[tokio::test]
async fn bucket_region_matches_lowercase_residency_policy() {
    let f = Fixture::new().await;
    f.server.lock().unwrap().fault = "uppercase";
    let p = f.start().await.unwrap();
    let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let bucket = page
        .resources
        .iter()
        .find(|o| o.key.kind.as_str() == "bucket")
        .unwrap();
    assert_eq!(bucket.key.region.as_str(), "southamerica-east1");
    assert!(p.observe(&f.ctx, bucket.key.clone()).await.is_ok());
}

#[tokio::test]
async fn regional_quotas_page_in_order_beyond_the_old_node_limit() {
    let f = Fixture::new().await;
    f.server.lock().unwrap().fault = "many-quotas";
    let p = f.start().await.unwrap();
    let mut page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let snapshot = page.snapshot.clone();
    let mut keys = Vec::new();
    loop {
        assert!(!page.partial);
        assert_eq!(page.snapshot, snapshot);
        assert!(page.resources.len() <= 128);
        keys.extend(page.resources.into_iter().map(|o| o.key));
        let Some(cursor) = page.next else { break };
        assert_eq!(keys.len() % 128, 0);
        page = p
            .discover(
                &f.ctx,
                PageQuery {
                    snapshot: Some(snapshot.clone()),
                    cursor: Some(cursor),
                },
            )
            .await
            .unwrap();
    }
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(
        keys.iter().filter(|k| k.kind.as_str() == "quota").count(),
        74 * 113
    );
}

#[tokio::test]
async fn empty_collections_preserve_the_rest_of_discovery() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for fault in ["empty", "empty-sql", "empty-children"] {
        f.server.lock().unwrap().fault = fault;
        let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
        assert!(!page.partial && page.next.is_none());
        let count = |kind: &str| {
            page.resources
                .iter()
                .filter(|o| o.key.kind.as_str() == kind)
                .count()
        };
        assert_eq!(count("disk"), 2);
        assert_eq!(
            count("cloud-sql-shared") + count("sql-user") + count("sql-database"),
            0
        );
        if fault == "empty-children" {
            assert_eq!(count("cloud-sql"), 2);
            assert_eq!(count("cloud-run"), 2);
        } else {
            assert_eq!(
                count("cloud-sql") + count("cloud-run") + count("firewall"),
                0
            );
        }
        if fault == "empty" {
            assert_eq!(count("bucket"), 0);
        }
    }
}

#[tokio::test]
async fn loss_of_a_page_invalidates_previous_completeness() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let mut registry = Registry::default();
    assert_eq!(
        registry.refresh(&p, &f.ctx).await,
        Ok(Event::InventoryComplete)
    );
    for fault in [
        "deny",
        "duplicate",
        "limit",
        "unreachable",
        "broken",
        "missing",
        "missing-scope",
        "empty-name",
        "child-name",
        "foreign-run",
        "long-number",
        "foreign-sql",
        "run-iam",
        "sql-iam",
        "disabled-child",
        "disabled-later",
        "disabled-required",
        "disabled-with-dependency",
        "wrong-status",
        "foreign-disk",
        "null",
        "non-array",
        "unexpected",
        "run-warning",
        "wrong-kind",
        "extra",
        "continued",
        "truncated",
        "repeat",
        "oversize",
        "sts",
        "iam",
    ] {
        f.server.lock().unwrap().fault = fault;
        assert_eq!(
            p.discover(&f.ctx, PageQuery::default()).await,
            Err(Failure::Incomplete),
            "{fault}"
        );
        assert_eq!(
            registry.refresh(&p, &f.ctx).await,
            Ok(Event::InventoryPartial),
            "{fault}"
        );
        assert_eq!(registry.status(&f.ctx.scope), Inventory::Partial);
    }
}

#[tokio::test]
async fn rotation_revocation_and_claim_denials_precede_exchange() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let quote = || async { p.quote(&f.ctx, &endpoint()).await };
    let initial = f.server.lock().unwrap().jwt.clone();
    quote().await.unwrap();
    let rotated = issue(&f.server, "second", "ES256", f.claims.clone(), true);
    f.write("subject.jwt", &rotated);
    quote().await.unwrap();
    f.write("subject.jwt", &initial);
    assert_eq!(quote().await, Err(Failure::PolicyDenied));
    for (kid, alg) in [
        ("unknown", "ES256"),
        ("second", "none"),
        ("second", "HS256"),
        ("second", "ES256"),
    ] {
        f.write(
            "subject.jwt",
            &issue(&f.server, kid, alg, f.claims.clone(), false),
        );
        assert_eq!(quote().await, Err(Failure::PolicyDenied));
    }
    for (field, value) in [
        ("aud", json!("workload")),
        ("sub", json!("job")),
        ("project_id", json!("other")),
        ("iss", json!("wrong")),
        ("role", json!("runtime")),
        ("exp", json!(0)),
        ("nbf", json!(now())),
    ] {
        let mut claims = f.claims.clone();
        claims[field] = value;
        f.write(
            "subject.jwt",
            &issue(&f.server, "third", "ES256", claims, true),
        );
        assert_eq!(
            p.discover(&f.ctx, PageQuery::default()).await,
            Err(Failure::PolicyDenied),
            "{field}"
        );
    }
    let expired_key = issue(&f.server, "expired", "ES256", f.claims.clone(), true);
    f.server.lock().unwrap().jwk["exp"] = json!(0);
    f.write("subject.jwt", &expired_key);
    assert_eq!(quote().await, Err(Failure::PolicyDenied));
    let mut claims = f.claims.clone();
    claims["aud"] = json!("workload");
    claims["sub"] = json!("job");
    claims["project_id"] = json!("other");
    claims["role"] = json!("runtime");
    f.write(
        "subject.jwt",
        &issue(&f.server, "runtime", "ES256", claims, true),
    );
    assert_eq!(
        p.discover(&f.ctx, PageQuery::default()).await,
        Err(Failure::PolicyDenied)
    );
    let state = f.server.lock().unwrap();
    assert_eq!(state.exchanges, 2);
    assert_eq!(state.reads, 0);
}

fn init() -> Value {
    json!({"protocol":PROTOCOL,"schema":SCHEMA})
}

#[tokio::test]
async fn strict_stdio_refuses_writes_and_unknown_methods_and_keeps_secrets_local() {
    let f = Fixture::new().await;
    f.write("gcp.json", &f.config.to_string());
    let verified = Verified::<ProviderProtocol>::load(&f.work, NAME).unwrap();
    let mut session = Session::start(&verified, &f.work, 2 << 20, Policy::Compatible).unwrap();
    let budget = Duration::from_secs(10);
    assert!(matches!(
        session
            .call::<Initialize>("initialize", init(), budget)
            .await,
        Ok(Reply::Result(_))
    ));
    for method in ["capacity.ensure", "inventory.delete", "unknown"] {
        assert!(matches!(
            session
                .call::<Value>(method, json!({"probe":CANARY}), budget)
                .await,
            Ok(Reply::Error { code: -32601, .. })
        ));
    }
    assert_eq!(f.server.lock().unwrap().exchanges, 0);
    let key = ResourceKey {
        scope: f.ctx.scope.clone(),
        kind: id("gce"),
        region: id("test-1-a"),
        external_id: id(&Digest::of(b"a").to_hex()),
    };
    let params = json!({"scope":f.ctx.scope,"purpose":f.ctx.purpose,"policy_rev":f.ctx.policy_rev,"input":key});
    let Reply::Result(obs) = session
        .call::<Observation>("capacity.observe", params.clone(), budget)
        .await
        .unwrap()
    else {
        panic!("capacity observation failed")
    };
    assert_eq!(obs.key, key);
    assert_eq!(f.server.lock().unwrap().reads, 2);
    f.server.lock().unwrap().fault = "deny";
    let mut params = params;
    params["input"]["kind"] = json!("disk");
    let Reply::Error { data, .. } = session
        .call::<Value>("capacity.observe", params, budget)
        .await
        .unwrap()
    else {
        panic!("denied page accepted")
    };
    assert_eq!(data, Some(json!(Failure::Incomplete)));
}

#[tokio::test]
async fn static_credentials_and_insecure_origins_are_refused() {
    let mut f = Fixture::new().await;
    let clean = f.config.clone();
    for extra in [
        json!({"type":"service_account"}),
        json!({"private_key":CANARY}),
        json!({"GOOGLE_APPLICATION_CREDENTIALS":CANARY}),
    ] {
        f.config = clean.clone();
        f.config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(f.start().await.is_err());
    }
    f.config = clean.clone();
    f.write("gcp.json", &clean.to_string());
    for (name, value) in [
        ("GOOGLE_APPLICATION_CREDENTIALS", CANARY.to_owned()),
        (
            "EXTRA",
            json!({"type":"service_account","private_key":CANARY}).to_string(),
        ),
    ] {
        let mut child = Command::new(BIN)
            .env_clear()
            .env(name, value)
            .current_dir(&f.work)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let frame = json!({"id":1,"method":"initialize","jsonrpc":"2.0","params":init()});
        writeln!(child.stdin.take().unwrap(), "{frame}").unwrap();
        let output = child.wait_with_output().unwrap();
        let answer = String::from_utf8(output.stdout).unwrap();
        assert!(!answer.contains(CANARY) && output.stderr.is_empty());
        assert_eq!(
            serde_json::from_str::<Value>(&answer).unwrap()["error"]["data"],
            "policy_denied"
        );
    }
    f.config["test_loopback"] = Value::Null;
    let p = f.start().await.unwrap();
    assert_eq!(
        p.discover(&f.ctx, PageQuery::default()).await,
        Err(Failure::PolicyDenied)
    );
    for field in ["project", "subject", "audience"] {
        f.config = clean.clone();
        f.config["federation"]["runtime"][field] = clean["federation"]["lifecycle"][field].clone();
        let p = f.start().await.unwrap();
        assert_eq!(
            p.discover(&f.ctx, PageQuery::default()).await,
            Err(Failure::PolicyDenied)
        );
    }
    assert_eq!(f.server.lock().unwrap().exchanges, 0);
}

#[tokio::test]
async fn pricing_requires_exact_verified_same_currency_amounts() {
    let mut f = Fixture::new().await;
    let spec = endpoint();
    let base = rate(&spec, "run_cpu");
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("credit");
    let mut unknown = base.clone();
    unknown["credit"]["verified"] = json!(false);
    let mut zero = base.clone();
    zero["credit"]["amount"]["units"] = json!("0");
    f.config["rates"] = json!([missing, unknown, zero]);
    let quotes = f.start().await.unwrap().quote(&f.ctx, &spec).await.unwrap();
    assert_eq!(quotes[0].tariff.compute_micros, Field::Known(2_000_123));
    assert_eq!(
        quotes[0].tariff.credit_micros,
        Field::Unknown(Reason::Missing)
    );
    assert_eq!(
        quotes[1].tariff.credit_micros,
        Field::Unknown(Reason::Unverified)
    );
    assert_eq!(
        quotes[1].tariff.effective_micros(),
        Err(Failure::Incomplete)
    );
    assert_eq!(quotes[2].tariff.effective_micros(), Ok(2_000_126));
    for (field, bad) in [
        ("currencyCode", json!("USD")),
        ("units", json!("18446744073709551615")),
        ("nanos", json!(1)),
        ("nanos", json!(1000000000)),
    ] {
        let mut invalid = base.clone();
        invalid["transfer"][field] = bad;
        f.config["rates"] = json!([invalid]);
        assert_eq!(
            f.start().await.unwrap().quote(&f.ctx, &spec).await,
            Err(Failure::Incomplete)
        );
    }
}

#[tokio::test]
async fn only_native_elastic_shapes_and_private_accelerators_are_quoted() {
    let mut f = Fixture::new().await;
    let Spec::Endpoint(mut e) = endpoint() else {
        unreachable!()
    };
    let mut placement = e.placement.clone();
    placement.scale.min = 1;
    let host = HostSpec {
        image: Digest::of(b"image"),
        architecture: id("amd64"),
        cores: 2,
        memory_mib: 2048,
        disk_gib: 10,
        network: Digest::of(b"net"),
        persistent_state: true,
        placement,
    };
    for (arch, product) in [("amd64", "e2"), ("arm64", "c4a")] {
        let spec = Spec::Host(HostSpec {
            architecture: id(arch),
            ..host.clone()
        });
        f.bind(&spec);
        f.config["rates"] = json!([rate(&spec, product)]);
        let offer = f
            .start()
            .await
            .unwrap()
            .quote(&f.ctx, &spec)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(offer.key.kind, id(product));
        assert_eq!(offer.shape.execution, Execution::OciAnchor);
        assert!(!offer.shape.kvm && !offer.shape.nested);
    }
    for (extension, product) in [
        (MicroVMExtension::Inference, "run_gpu"),
        (MicroVMExtension::Machine, "regional_gpu"),
    ] {
        e.extension = extension;
        for (gpu, ingress, egress, allowed) in [
            ("nvidia-l4", true, true, true),
            ("nvidia-rtx-pro-6000", true, true, true),
            ("nvidia-rtx-pro-6000", false, true, false),
            ("nvidia-rtx-pro-6000", true, false, false),
            ("unknown", true, true, false),
        ] {
            e.accelerator = Some(id(gpu));
            e.private_ingress = ingress;
            e.private_egress = egress;
            let spec = Spec::Endpoint(e.clone());
            f.bind(&spec);
            f.config["rates"] = json!([rate(&spec, product)]);
            let result = f.start().await.unwrap().quote(&f.ctx, &spec).await;
            if allowed {
                let offer = &result.unwrap()[0];
                assert_eq!(offer.shape.machine, Machine::NativeGpu);
                assert_eq!(offer.shape.accelerator, e.accelerator);
                assert!(!offer.shape.nested && !offer.shape.kvm);
                assert_eq!(offer.scale.min, 0);
            } else {
                assert_eq!(result, Err(Failure::PolicyDenied));
            }
        }
    }
    let spec = Spec::Host(HostSpec {
        persistent_state: false,
        ..host
    });
    f.bind(&spec);
    f.config["rates"] = json!([rate(&spec, "e2")]);
    assert_eq!(
        f.start().await.unwrap().quote(&f.ctx, &spec).await,
        Err(Failure::PolicyDenied)
    );
    for invalid in ["nested-kvm", "c3.metal"] {
        f.config["rates"] = json!([rate(&spec, invalid)]);
        assert!(f.start().await.is_err());
    }
}

#[tokio::test]
async fn raw_frames_never_echo_the_grant_or_upstream_diagnostics() {
    let f = Fixture::new().await;
    f.write("gcp.json", &f.config.to_string());
    let grant = f.server.lock().unwrap().jwt.clone();
    let params = json!({"scope":f.ctx.scope,"purpose":f.ctx.purpose,"policy_rev":f.ctx.policy_rev,"input":{}});
    for fault in ["", "sts", "iam", "deny"] {
        f.server.lock().unwrap().fault = fault;
        let dir = f.work.clone();
        let frames = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":init()}),
            json!({"jsonrpc":"2.0","id":2,"method":"inventory.discover","params":params}),
            json!({"jsonrpc":"2.0","id":3,"method":"unknown","params":{"value":CANARY}}),
        ];
        let output = tokio::task::spawn_blocking(move || {
            let mut child = Command::new(BIN)
                .env_clear()
                .current_dir(dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            for frame in frames {
                writeln!(input, "{frame}").unwrap();
            }
            drop(input);
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        assert!(!stdout.contains(CANARY) && !stdout.contains(&grant));
        let frames: Vec<Value> = stdout
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[1].get("result").is_some(), fault.is_empty());
        assert_eq!(frames[2]["error"]["code"], -32601);
    }
}

#[tokio::test]
async fn snapshot_cursors_are_scoped_and_never_refetch_a_prefix() {
    let f = Fixture::new().await;
    f.server.lock().unwrap().fault = "large";
    let p = f.start().await.unwrap();
    let first = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    assert_eq!(first.resources.len(), 128);
    assert!(first.next.is_some());
    let reads = f.server.lock().unwrap().reads;
    let mut query = PageQuery {
        snapshot: Some(id("wrong")),
        cursor: first.next,
    };
    assert_eq!(
        p.discover(&f.ctx, query.clone()).await,
        Err(Failure::Incomplete)
    );
    query.snapshot = Some(first.snapshot.clone());
    let second = p.discover(&f.ctx, query).await.unwrap();
    assert_eq!(first.snapshot, second.snapshot);
    assert!(second.next.is_none() && !second.partial);
    assert!(first.resources.last().unwrap().key < second.resources.first().unwrap().key);
    assert_eq!(reads, f.server.lock().unwrap().reads);
}

#[tokio::test]
async fn run_observation_checks_rs256_before_exchange_or_inventory_reads() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let jwt = mock::issue_rsa(&f.server, f.claims.clone());
    let (message, signature) = jwt.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    signature[0] ^= 1;
    f.write(
        "subject.jwt",
        &format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)),
    );
    let key = run_key(&f, "a");
    assert_eq!(
        p.observe(&f.ctx, key.clone()).await,
        Err(Failure::PolicyDenied)
    );
    assert_eq!(f.server.lock().unwrap().exchanges, 0);
    assert_eq!(f.server.lock().unwrap().reads, 0);

    f.write("subject.jwt", &jwt);
    assert_eq!(p.observe(&f.ctx, key.clone()).await.unwrap().key, key);
    assert_eq!(f.server.lock().unwrap().exchanges, 1);
}

#[tokio::test]
async fn rsa_assertion_is_verified_before_exchange() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let jwt = mock::issue_rsa(&f.server, f.claims.clone());
    f.write("subject.jwt", &jwt);
    assert_eq!(p.quote(&f.ctx, &endpoint()).await.unwrap().len(), 1);
    let (message, signature) = jwt.rsplit_once('.').unwrap();
    let altered = if signature.starts_with('A') { "B" } else { "A" };
    f.write(
        "subject.jwt",
        &format!("{message}.{altered}{}", &signature[1..]),
    );
    assert_eq!(
        p.quote(&f.ctx, &endpoint()).await,
        Err(Failure::PolicyDenied)
    );
    assert_eq!(f.server.lock().unwrap().exchanges, 1);
}

#[tokio::test]
async fn assertion_symlink_is_refused() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let path = f.work.join("subject.jwt");
    std::fs::rename(&path, f.work.join("original")).unwrap();
    std::os::unix::fs::symlink("original", path).unwrap();
    assert_eq!(
        p.quote(&f.ctx, &endpoint()).await,
        Err(Failure::PolicyDenied)
    );
    assert_eq!(f.server.lock().unwrap().exchanges, 0);
}
