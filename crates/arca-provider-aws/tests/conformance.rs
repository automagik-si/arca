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
        ("ec2", 1),
        ("ec2-metal", 1),
        ("ec2-nested", 1),
        ("ebs", 1),
        ("subnet", 2),
        ("nat-gateway", 2),
        ("route-table", 1),
        ("internet-gateway", 1),
        ("vpc-peering", 1),
        ("alb", 1),
        ("rds-shared", 1),
        ("rds-database", 2),
        ("ecs-cluster", 1),
        ("ecs-service", 1),
        ("ecs-task", 1),
    ] {
        assert_eq!(count(kind), n, "{kind}");
    }
    let find = |kind: &str| {
        page.resources
            .iter()
            .find(|o| o.key.kind.as_str() == kind)
            .unwrap()
    };
    for obs in &page.resources {
        assert_eq!(obs.ownership, Field::Unknown(Reason::Unverified));
        assert!(
            obs.dependencies
                .iter()
                .all(|dep| page.resources.iter().any(|o| o.key == *dep))
        );
    }
    let vm = find("ec2");
    assert!(vm.dependencies.contains(&find("ebs").key));
    let obs = p.observe(c, vm.key.clone()).await.unwrap();
    assert_eq!(obs.revision, vm.revision);
    let db = find("rds-shared");
    for kind in ["rds-database", "ecs-service"] {
        assert!(
            page.resources
                .iter()
                .filter(|r| r.key.kind.as_str() == kind)
                .all(|r| r.dependencies.contains(&db.key))
        );
    }
    let graph = p.inventory(c, find("ecs-task").key.clone()).await.unwrap();
    assert!(graph.resources.iter().any(|r| r.key == db.key));
    assert!(
        graph
            .resources
            .iter()
            .any(|r| r.key.kind.as_str() == "nat-gateway")
    );
    assert!(
        find("route-table")
            .dependencies
            .iter()
            .any(|k| k.kind.as_str() == "nat-gateway")
    );
    let again = p.discover(c, PageQuery::default()).await.unwrap();
    assert_eq!(again.snapshot, page.snapshot);
    let quotes = p.quote(c, &endpoint()).await.unwrap();
    assert_eq!(quotes.len(), 1);
    let q = &quotes[0];
    assert_eq!(q.tariff.effective_micros(), Ok(1_027_124));
    assert_eq!(q.tariff.currency, id("BRL"));
    assert!(!q.shape.nested && !q.shape.kvm && q.scale.min == 0);
    assert_eq!(q.shape.machine, Machine::Function);
    assert_eq!(q.tariff.overhead_micros, Field::Known(127_000));
    let state = f.server.lock().unwrap();
    assert!(state.cached > 0 && state.signed >= 22);
    assert_eq!(state.reads, state.signed);
}

#[tokio::test]
async fn terminated_instances_do_not_change_live_inventory() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let before = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    f.server.lock().unwrap().fault = "terminated";
    let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    assert!(!page.partial && page.next.is_none());
    assert_eq!(page.snapshot, before.snapshot);
    let vm = page
        .resources
        .iter()
        .find(|o| o.key.kind.as_str() == "ec2")
        .unwrap();
    let observed = p.observe(&f.ctx, vm.key.clone()).await.unwrap();
    assert_eq!(observed.revision, vm.revision);
    let graph = p.inventory(&f.ctx, vm.key.clone()).await.unwrap();
    assert!(graph.resources.iter().any(|o| o.key.kind.as_str() == "ebs"));
}

#[tokio::test]
async fn blackhole_routes_survive_nat_deletion_without_dangling_edges() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let before = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let table = before
        .resources
        .iter()
        .find(|o| o.key.kind.as_str() == "route-table")
        .unwrap();
    f.server.lock().unwrap().fault = "deleted-nat";
    let deleted = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let changed = deleted
        .resources
        .iter()
        .find(|o| o.key == table.key)
        .unwrap();
    assert_ne!(changed.revision, table.revision);
    assert_eq!(changed.dependencies, table.dependencies);
    assert_eq!(deleted.resources.len(), before.resources.len());
    f.server.lock().unwrap().fault = "blackhole";
    let aged_out = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    assert_eq!(aged_out.snapshot, deleted.snapshot);
}

#[tokio::test]
async fn gateway_load_balancer_depends_on_its_subnet() {
    let f = Fixture::new().await;
    f.server.lock().unwrap().fault = "gateway";
    let p = f.start().await.unwrap();
    let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
    let gateway = page
        .resources
        .iter()
        .find(|o| o.key.kind.as_str() == "gwlb")
        .unwrap();
    assert!(
        gateway
            .dependencies
            .iter()
            .any(|k| k.kind.as_str() == "subnet")
    );
}

#[tokio::test]
async fn empty_collections_preserve_the_rest_of_discovery() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for fault in ["empty", "empty-children"] {
        f.server.lock().unwrap().fault = fault;
        let page = p.discover(&f.ctx, PageQuery::default()).await.unwrap();
        assert!(!page.partial && page.next.is_none());
        assert_eq!(page.resources.is_empty(), fault == "empty");
        assert!(
            !page
                .resources
                .iter()
                .any(|o| matches!(o.key.kind.as_str(), "ecs-task" | "ecs-service"))
        );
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
    let snapshot = p
        .discover(&f.ctx, PageQuery::default())
        .await
        .unwrap()
        .snapshot;
    for fault in [
        "deny",
        "access",
        "missing",
        "broken",
        "oversize",
        "oversize-token",
        "limit",
        "repeat",
        "foreign",
        "detached",
        "attached-terminated",
        "foreign-terminated",
        "missing-nat",
        "missing-nat-subnet",
        "failures",
        "lost",
        "json",
        "missing-json",
        "duplicate-json",
        "cycle-json",
        "foreign-ecs",
        "ambiguous",
        "sts",
    ] {
        f.server.lock().unwrap().fault = fault;
        assert_eq!(
            p.poll(&f.ctx, Digest::of(b"missing")).await,
            Err(Failure::Incomplete)
        );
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
        assert_eq!(
            p.poll(&f.ctx, Digest::from_hex(snapshot.as_str()).unwrap())
                .await,
            Err(Failure::Incomplete)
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
        ("account_id", json!("444455556666")),
        ("region", json!("us-west-2")),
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
    f.write("aws.json", &f.config.to_string());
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
    let params = json!({"scope":f.ctx.scope,"purpose":f.ctx.purpose,"policy_rev":f.ctx.policy_rev,"input":{}});
    let Reply::Result(page) = session
        .call::<Page>("inventory.discover", params, budget)
        .await
        .unwrap()
    else {
        panic!("discovery failed")
    };
    let key = page.resources[0].key.clone();
    let params = json!({"scope":f.ctx.scope,"purpose":f.ctx.purpose,"policy_rev":f.ctx.policy_rev,"input":key});
    let Reply::Result(obs) = session
        .call::<Observation>("capacity.observe", params.clone(), budget)
        .await
        .unwrap()
    else {
        panic!("capacity observation failed")
    };
    assert_eq!(obs.key, key);

    f.server.lock().unwrap().fault = "deny";
    let mut params = params;
    params["input"]["kind"] = json!("ebs");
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
async fn iam_prefixes_in_verified_signatures_are_not_credentials() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let jwt = mock::issue_with_iam_markers(&f.server);
    assert!(jwt.rsplit_once('.').unwrap().1.contains("AKIAASIA"));
    f.write("subject.jwt", &jwt);
    p.quote(&f.ctx, &endpoint()).await.unwrap();
    let mut claims = f.claims.clone();
    claims["nonce"] = json!(format!("AKIA{}", "X".repeat(16)));
    f.write(
        "subject.jwt",
        &issue(&f.server, "second", "ES256", claims, true),
    );
    assert_eq!(
        p.quote(&f.ctx, &endpoint()).await,
        Err(Failure::PolicyDenied)
    );
    assert_eq!(f.server.lock().unwrap().exchanges, 1);
}

#[tokio::test]
async fn static_credentials_and_insecure_origins_are_refused() {
    let mut f = Fixture::new().await;
    let clean = f.config.clone();
    for extra in [
        json!({"accessKeyId":CANARY}),
        json!({"private_key":CANARY}),
        json!({"AWS_ACCESS_KEY_ID":CANARY}),
    ] {
        f.config = clean.clone();
        f.config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(f.start().await.is_err());
    }
    for prefix in ["AKIA", "ASIA", "AWS_SECRET_ACCESS_KEY"] {
        f.config = clean.clone();
        f.config["federation"]["runtime"]["audience"] = json!(format!("{prefix}{CANARY}"));
        assert!(f.start().await.is_err());
    }
    f.config = clean.clone();
    f.write("aws.json", &clean.to_string());
    for (name, value) in [
        ("AWS_ACCESS_KEY_ID", CANARY.to_owned()),
        ("AWS_SECRET_ACCESS_KEY", CANARY.to_owned()),
        ("AWS_SESSION_TOKEN", CANARY.to_owned()),
        ("AWS_CONFIG_FILE", CANARY.to_owned()),
        ("AWS_PROFILE", CANARY.to_owned()),
        ("AWS_SHARED_CREDENTIALS_FILE", CANARY.to_owned()),
        ("EXTRA", format!("AKIA{CANARY}")),
        ("EXTRA", format!("ASIA{CANARY}")),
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
    for field in ["role_arn", "subject", "audience", "allowed_regions"] {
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
async fn raw_frames_never_echo_the_grant_or_upstream_diagnostics() {
    let f = Fixture::new().await;
    f.write("aws.json", &f.config.to_string());
    let grant = f.server.lock().unwrap().jwt.clone();
    let params = json!({"scope":f.ctx.scope,"purpose":f.ctx.purpose,"policy_rev":f.ctx.policy_rev,"input":{}});
    for fault in ["", "sts", "expired", "deny"] {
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

#[tokio::test]
async fn scope_and_role_guards_precede_sts() {
    let mut f = Fixture::new().await;
    let clean = f.config.clone();
    for pointer in [
        "/federation/runtime/role_arn",
        "/federation/lifecycle/role_arn",
        "/federation/role",
        "/federation/lifecycle/allowed_regions",
        "/rates/0/region",
    ] {
        f.config = clean.clone();
        *f.config.pointer_mut(pointer).unwrap() = match pointer {
            "/federation/role" => json!("runtime"),
            "/federation/lifecycle/allowed_regions" => json!(["us-west-2"]),
            "/rates/0/region" => json!("us-west-2"),
            _ => json!("arn:aws:iam::444455556666:role/reader"),
        };
        let p = f.start().await.unwrap();
        assert_eq!(
            p.discover(&f.ctx, PageQuery::default()).await,
            Err(Failure::PolicyDenied)
        );
    }
    f.config = clean;
    let p = f.start().await.unwrap();
    let key = ResourceKey {
        scope: f.ctx.scope.clone(),
        region: id("us-west-2"),
        kind: id("ec2"),
        external_id: id("other"),
    };
    assert_eq!(p.observe(&f.ctx, key).await, Err(Failure::PolicyDenied));
    let state = f.server.lock().unwrap();
    assert_eq!((state.exchanges, state.reads), (0, 0));
}

#[tokio::test]
async fn verified_allocations_only_and_exact_costs() {
    let mut f = Fixture::new().await;
    let spec = endpoint();
    let base = rate(&spec, "lambda");
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("adjustment");
    let mut unknown = base.clone();
    unknown["adjustment"]["verified"] = json!(false);
    let mut wrong = base.clone();
    wrong["adjustment"]["linked"] = json!("444455556666");
    let mut partial = base.clone();
    partial["adjustment"]
        .as_object_mut()
        .unwrap()
        .remove("credit");
    f.config["rates"] = json!([missing, unknown, wrong, partial]);
    let offers = f.start().await.unwrap().quote(&f.ctx, &spec).await.unwrap();
    assert_eq!(offers.len(), 4);
    assert_eq!(
        offers[3].tariff.credit_micros,
        Field::Unknown(Reason::Missing)
    );
    assert_eq!(
        offers[0].tariff.credit_micros,
        Field::Unknown(Reason::Missing)
    );
    assert_eq!(
        offers[1].tariff.credit_micros,
        Field::Unknown(Reason::Unverified)
    );
    for q in offers {
        assert_eq!(q.usage, OfferUse::CompareOnly);
        assert_eq!(q.tariff.effective_micros(), Err(Failure::Incomplete));
    }
    for (path, value, failure) in [
        ("/network/lcu/2/currency", json!("USD"), Failure::Incomplete),
        ("/transfer/amount", json!("1.0000001"), Failure::Incomplete),
        (
            "/compute/amount",
            json!("9007199254.740992"),
            Failure::Incomplete,
        ),
        (
            "/network/nat_hourly/amount",
            json!("9007199254.740991"),
            Failure::Incomplete,
        ),
        (
            "/adjustment/discount/amount",
            json!("3"),
            Failure::Incomplete,
        ),
        ("/expires_ms", json!(now()), Failure::StaleQuote),
        ("/observed_ms", json!(now() + 60000), Failure::StaleQuote),
    ] {
        let mut fixture = base.clone();
        *fixture.pointer_mut(path).unwrap() = value;
        f.config["rates"] = json!([fixture]);
        assert_eq!(
            f.start().await.unwrap().quote(&f.ctx, &spec).await,
            Err(failure),
            "{path}"
        );
    }
}

#[tokio::test]
async fn native_placement_matrix() {
    let mut f = Fixture::new().await;
    let Spec::Endpoint(mut e) = endpoint() else {
        unreachable!()
    };
    for (product, extension, machine) in [
        ("lambda", MicroVMExtension::Event, Machine::Function),
        (
            "fargate_spot",
            MicroVMExtension::Task {
                interruptible: true,
            },
            Machine::Container,
        ),
    ] {
        e.extension = extension.clone();
        let spec = Spec::Endpoint(e.clone());
        f.bind(&spec);
        f.config["rates"] = json!([rate(&spec, product)]);
        let q = f
            .start()
            .await
            .unwrap()
            .quote(&f.ctx, &spec)
            .await
            .unwrap()
            .remove(0);
        assert_eq!(q.shape.machine, machine);
        assert_eq!(q.shape.execution, Execution::Native(extension));
        assert!(!q.shape.nested && !q.shape.kvm && q.scale.min == 0);
    }
    let mut placement = e.placement.clone();
    placement.scale.min = 1;
    let host = HostSpec {
        image: Digest::of(b"image"),
        architecture: id("arm64"),
        cores: 2,
        memory_mib: 2048,
        disk_gib: 10,
        network: Digest::of(b"net"),
        persistent_state: true,
        placement,
    };
    for (family, arch, state, nested, kvm, allowed) in [
        ("t4g", "arm64", true, false, false, true),
        ("c7g", "aarch64", true, false, false, true),
        ("c8g", "arm64", true, false, false, true),
        ("c7g.metal", "arm64", true, false, false, false),
        ("c7g", "amd64", true, false, false, false),
        ("t4g", "arm64", false, false, false, false),
        ("c7g", "arm64", true, true, false, false),
        ("c7g", "arm64", true, false, true, false),
    ] {
        let spec = Spec::Host(HostSpec {
            architecture: id(arch),
            persistent_state: state,
            ..host.clone()
        });
        f.bind(&spec);
        let mut fixture = rate(&spec, "graviton_anchor");
        fixture["family"] = json!(family);
        fixture["nested"] = json!(nested);
        fixture["kvm"] = json!(kvm);
        f.config["rates"] = json!([fixture]);
        let result = f.start().await.unwrap().quote(&f.ctx, &spec).await;
        if allowed {
            let q = result.unwrap().remove(0);
            assert_eq!(q.shape.execution, Execution::OciAnchor);
            assert!(!q.shape.nested && !q.shape.kvm && q.scale.min > 0);
        } else {
            assert_eq!(result, Err(Failure::PolicyDenied));
        }
    }
    e.extension = MicroVMExtension::Machine;
    for (family, gpu, ingress, egress, allowed) in [
        ("g7e", "nvidia-rtx-pro-6000", true, true, true),
        ("g6e", "nvidia-l40s", true, true, true),
        ("g6", "nvidia-l4", true, true, true),
        ("g6", "nvidia-l40s", true, true, false),
        ("g6", "nvidia-l4", false, true, false),
        ("g6", "nvidia-l4", true, false, false),
    ] {
        e.accelerator = Some(id(gpu));
        e.private_ingress = ingress;
        e.private_egress = egress;
        let spec = Spec::Endpoint(e.clone());
        f.bind(&spec);
        let mut fixture = rate(&spec, "regional_gpu");
        fixture["family"] = json!(family);
        f.config["rates"] = json!([fixture]);
        let result = f.start().await.unwrap().quote(&f.ctx, &spec).await;
        if allowed {
            let q = result.unwrap().remove(0);
            assert_eq!(q.shape.machine, Machine::NativeGpu);
            assert!(!q.shape.nested && !q.shape.kvm);
        } else {
            assert_eq!(result, Err(Failure::PolicyDenied));
        }
    }
}

#[tokio::test]
async fn scan_limits_are_shared_across_collections() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for (fault, limit) in [("limit", 64), ("scan-pages", 256), ("scan-size", 8)] {
        let before = {
            let mut s = f.server.lock().unwrap();
            s.fault = fault;
            s.reads
        };
        assert_eq!(
            p.discover(&f.ctx, PageQuery::default()).await,
            Err(Failure::Incomplete)
        );
        assert_eq!(f.server.lock().unwrap().reads - before, limit, "{fault}");
    }
}

#[tokio::test]
async fn revalidation_refuses_revocation_duplicates_and_mismatched_key_metadata() {
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    let quote = || async { p.quote(&f.ctx, &endpoint()).await };
    quote().await.unwrap();
    quote().await.unwrap();
    assert_eq!(f.server.lock().unwrap().cached, 1);
    for fault in ["revoked", "duplicate"] {
        {
            let mut s = f.server.lock().unwrap();
            s.fault = fault;
            s.version += 1;
        }
        assert_eq!(quote().await, Err(Failure::PolicyDenied));
    }
    f.server.lock().unwrap().fault = "";
    for (field, value) in [
        ("kty", "RSA"),
        ("crv", "P-384"),
        ("alg", "RS256"),
        ("use", "enc"),
    ] {
        f.write(
            "subject.jwt",
            &issue(&f.server, "new", "ES256", f.claims.clone(), true),
        );
        f.server.lock().unwrap().jwk[field] = json!(value);
        assert_eq!(quote().await, Err(Failure::PolicyDenied), "{field}");
    }
    let mut claims = f.claims.clone();
    claims["AWS_SECRET_ACCESS_KEY"] = json!(CANARY);
    f.write(
        "subject.jwt",
        &issue(&f.server, "bad", "ES256", claims, true),
    );
    assert_eq!(quote().await, Err(Failure::PolicyDenied));
    assert_eq!(f.server.lock().unwrap().exchanges, 2);
}

#[tokio::test]
async fn private_assertion_requires_exact_modes_and_bounded_size() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new().await;
    let p = f.start().await.unwrap();
    for (path, mode) in [(f.work.clone(), 0o750), (f.work.join("subject.jwt"), 0o640)] {
        let original = fs::metadata(&path).unwrap().permissions();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            p.quote(&f.ctx, &endpoint()).await,
            Err(Failure::PolicyDenied)
        );
        fs::set_permissions(&path, original).unwrap();
    }
    f.write("subject.jwt", &"x".repeat((256 << 10) + 1));
    assert_eq!(
        p.quote(&f.ctx, &endpoint()).await,
        Err(Failure::PolicyDenied)
    );
    assert_eq!(f.server.lock().unwrap().exchanges, 0);
}
