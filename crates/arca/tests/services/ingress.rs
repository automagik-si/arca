//! Unified ingress tools against fake Incus. No external service is contacted.
use super::*;
use arca_incus::exec::{EDGE_CONFIG, EDGE_CONFIG_KEPT, ExecCommand};
use arca_incus::fake::ExecScript;

const LISTEN: &str = "198.51.100.7";
const APP_IP: &str = "203.0.113.18";
const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TUNNEL: &str = "01234567-89ab-cdef-0123-456789abcdef";

fn app(name: &str) -> Value {
    hand_instance(
        name,
        "other",
        json!({
            "eth0": {"type":"nic", "name":"eth0", "network":"br1", "ipv4.address":APP_IP}
        }),
    )
}

fn ingress_rig() -> (Rig, common::Scratch) {
    let owner = common::Scratch::new("ingress-owner");
    let verifier = common::verifier_with_passkeys(
        &owner,
        &[],
        &webauthn::SoftPasskey::from_seed(7).line(common::NAMESPACE),
        "ingress",
    );
    let mut rig = Rig::with_verifier(
        FakeState {
            server: json!({}),
            projects: vec![],
            instances: vec![app("site"), app("offline"), app("no-ip")],
            networks: vec![],
            pools: vec![(
                "pool1".into(),
                json!({"name":"pool1", "driver":"dir", "config":{}}),
            )],
        },
        vec![PROJECT.into()],
        Some("192.0.2.0/24"),
        Some(verifier),
        None,
    );
    Arc::make_mut(&mut rig.cfg).kernel.service_listen_addresses = vec![LISTEN.into()];
    rig.fake
        .set_host_interfaces(vec![("eth0".to_string(), vec![LISTEN.parse().unwrap()])]);
    rig.handlers = service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone())
        .into_iter()
        .collect();

    for (name, contents) in [
        (
            "arca-edge",
            include_str!("../../../../templates/arca-edge.json"),
        ),
        (
            "cloudflare-tunnel",
            include_str!("../../../../templates/cloudflare-tunnel.json"),
        ),
        (
            "tailscale",
            include_str!("../../../../templates/tailscale.json"),
        ),
    ] {
        rig.template(name, serde_json::from_str(contents).unwrap());
    }
    let templates = rig.dir.join("templates");
    fs::write(
        templates.join("arca-edge.sh"),
        include_str!("../../../../templates/arca-edge.sh"),
    )
    .unwrap();
    fs::write(
        templates.join("tailscale.sh"),
        include_str!("../../../../templates/tailscale.sh"),
    )
    .unwrap();
    rig.template("nats", nats_template());
    (rig, owner)
}

fn config() -> Value {
    json!({"account_id":ACCOUNT,"tunnel_id":TUNNEL,"internal_port":8181})
}

fn propose_setup(rig: &Rig, args: Value) -> Value {
    use arca::handlers::{ActionSlot, plan_handlers_served};
    let handlers = plan_handlers_served(
        rig.kernel.clone(),
        Arc::new(|| NOW),
        None,
        None,
        None,
        None,
        ActionSlot::default(),
        Some(rig.cfg.clone()),
    )
    .into_iter()
    .collect::<HashMap<_, _>>();
    let viewer = Caller {
        token_id: "viewer".into(),
        scope: Scope::Viewer,
        tools: None,
        limits: Default::default(),
    };
    handlers["action_propose"]
        .call(json!({"action":"ingress_setup", "args":args}), &viewer)
        .unwrap()
}

fn approve_setup_proposal(rig: &Rig, proposal: &Value) -> arca::kernel::ApprovedAction {
    use arca::handlers::{action_statement, approve_action};

    let passkey = webauthn::SoftPasskey::from_seed(7);
    let id = proposal["id"].as_str().unwrap();
    let statement = action_statement(
        "node1",
        id,
        "ingress_setup",
        proposal["argsDigest"].as_str().unwrap(),
        NOW,
        &"a".repeat(32),
    )
    .unwrap();
    let proof = passkey.assert(&webauthn::Assert::over(
        common::NAMESPACE,
        statement.as_bytes(),
    ));
    let approval = webauthn::passkey_approval(&statement, &proof);
    approve_action(
        &mut rig.kernel.lock().unwrap(),
        &json!({"plan":id,"approval":approval}),
        NOW,
    )
    .unwrap()
}

fn setup_executor(rig: &Rig) -> arca::handlers::ActionExecutor {
    arca::handlers::ActionExecutor::new([("ingress_setup", rig.handlers["ingress_setup"].clone())])
}

fn approved_setup(rig: &Rig, args: Value) -> Value {
    let approved = approve_setup_proposal(rig, &propose_setup(rig, args));
    let result = setup_executor(rig)
        .run(&approved.action, &approved.args, &approved.grant)
        .unwrap();
    let schema = (arca_api::verb("ingress_setup").unwrap().result)();
    arca_api::conforms(&schema, &result).unwrap();
    result
}

fn call(rig: &Rig, verb: &str, args: Value) -> Value {
    let answer = rig
        .call(verb, args)
        .unwrap_or_else(|error| panic!("{verb}: {error:?}"));
    let schema = (arca_api::verb(verb).unwrap().result)();
    arca_api::conforms(&schema, &answer).unwrap_or_else(|why| panic!("{verb}: {why}: {answer}"));
    answer
}

fn reload(rig: &Rig) {
    rig.fake
        .script_exec(ExecScript::new(ExecCommand::EdgeReload.argv(), 0, ""));
}

/// Gives the edge the token of the DNS challenge, and an ingress token that Arca refuses to use: every route can be
/// added, and nothing is sent to Cloudflare.
fn dns_token_only(rig: &Rig) {
    for (key, value) in [
        ("CLOUDFLARE_API_TOKEN", "synthetic-dns-credential"),
        ("CLOUDFLARE_INGRESS_TOKEN", "not usable"),
    ] {
        call(
            rig,
            "service_secret_set",
            json!({"name":"edge", "key":key, "value":value}),
        );
    }
}

fn add(rig: &Rig, hostname: &str, instance: &str, reach: &str) -> Value {
    reload(rig);
    call(
        rig,
        "route_add",
        json!({
            "hostname":hostname, "instance":instance, "project":"other", "port":8000, "reach":reach
        }),
    )
}

fn files(rig: &Rig, path: &str) -> String {
    String::from_utf8(rig.fake.service_files()[&format!("{PROJECT}/edge:{path}")].clone()).unwrap()
}

#[test]
fn approved_setup_binds_edge_registry_and_private_destinations_across_journal_reload() {
    use arca::action_proposal::ActionProposalStore;
    use arca::config::ServiceDestination;
    use arca_netproject::destination::Destination;

    let (mut rig, _owner) = ingress_rig();
    let destination = Destination {
        address: std::net::Ipv4Addr::new(100, 64, 0, 20),
        port: 8443,
    };
    Arc::make_mut(&mut rig.cfg)
        .kernel
        .service_destinations
        .push(ServiceDestination {
            service: "edge".into(),
            address: destination.address.to_string(),
            port: destination.port,
        });
    rig.handlers = service_handlers(rig.kernel.clone(), Arc::new(|| NOW), rig.cfg.clone())
        .into_iter()
        .collect();
    let registry = "https://ghcr.io";
    let password = "synthetic-pull-password";
    let (_, setter) = arca::registry::registry_handlers(rig.cfg.clone())
        .into_iter()
        .find(|(verb, _)| *verb == "registry_secret_set")
        .unwrap();
    setter
        .call(
            json!({"server":registry,"username":"puller","password":password}),
            &Caller {
                token_id: "doctor".into(),
                scope: Scope::Doctor,
                tools: None,
                limits: Default::default(),
            },
        )
        .unwrap();
    let proposal = propose_setup(&rig, json!({}));
    let id = proposal["id"].as_str().unwrap();
    let reopened = ActionProposalStore::open(&rig.dir, NOW, None);
    let stored = reopened.get(id).unwrap();
    assert_eq!(stored.args, proposal["args"]);
    assert_eq!(stored.args_digest, proposal["argsDigest"]);
    assert_eq!(stored.args["edge_create"]["registry"], registry);
    assert_eq!(
        stored.args["edge_create"]["destinations"],
        json!([destination])
    );
    let row = |label| {
        stored
            .details
            .iter()
            .find(|row| row.label == label)
            .unwrap()
            .value
            .as_str()
    };
    assert_eq!(row("Registry"), arca::registry::card_words(registry));
    assert!(row("Private network").contains(&format!(
        "{} on tcp port {}",
        destination.address, destination.port
    )));
    assert!(!proposal.to_string().contains(password));

    let approved = approve_setup_proposal(&rig, &proposal);
    assert_eq!(approved.args, stored.args);
    let answer = setup_executor(&rig)
        .run(&approved.action, &approved.args, &approved.grant)
        .unwrap();
    assert_eq!(answer["edge"]["created"], true);
    let kernel = rig.kernel.lock().unwrap();
    let config = &kernel
        .entries()
        .iter()
        .find(|entry| entry.id.0 == "service-edge")
        .unwrap()
        .config;
    assert_eq!(config["destinations"], json!([destination]));
}

#[test]
fn setup_without_approval_creates_neither_edge_nor_connector() {
    let (rig, _owner) = ingress_rig();
    let writes = rig.fake.writes().len();
    let error = rig
        .call("ingress_setup", json!({"cloudflare":config()}))
        .unwrap_err();
    assert!(matches!(error, CallError::Refused { code, message }
        if code == "NotApproved" && message.contains("action_propose") && message.contains("ingress_setup")));
    assert_eq!(rig.fake.writes().len(), writes);
    assert_eq!(rig.fake.instance_status(PROJECT, "edge"), None);
    assert_eq!(rig.fake.instance_status(PROJECT, "tunnel"), None);
    assert_eq!(call(&rig, "ingress_status", json!({}))["configured"], false);
}

#[test]
fn setup_and_secret_set_prepare_all_four_reaches_and_viewer_status_is_safe() {
    let (rig, _owner) = ingress_rig();
    let args = json!({"tailnet_hostname":"edge", "cloudflare":config()});
    let initial = approved_setup(&rig, args.clone());
    assert_eq!(
        initial["edge"],
        json!({"name":"edge", "created":true, "state":"stopped"})
    );
    assert_eq!(initial["tailnet"]["hostname"], "edge");
    assert_eq!(initial["cloudflare"]["connector_created"], true);
    assert_eq!(initial["cloudflare"]["linked"], true);
    assert_eq!(initial["cloudflare"]["internal_port"], 8181);
    assert_eq!(
        initial["missing_secrets"],
        json!([
            {"service":"edge", "env":"CLOUDFLARE_API_TOKEN"},
            {"service":"edge", "env":"TS_AUTHKEY"},
            {"service":"edge", "env":"CLOUDFLARE_INGRESS_TOKEN"},
            {"service":"tunnel", "env":"TUNNEL_TOKEN"}
        ])
    );
    let connector = rig.service_config("tunnel");
    assert_eq!(connector.links.len(), 1);
    assert_eq!(connector.links[0].to, "edge");
    assert_eq!(connector.links[0].port, 8181);
    let edge = rig.service_config("edge");
    let ingress = rig
        .get(&format!("/1.0/network-acls/{}?project=default", edge.acl()))
        .unwrap();
    let source = format!("{}/32", connector.ipv4);
    let grants = ingress["ingress"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|rule| rule["source"] == source)
        .map(|rule| rule["destination_port"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(grants, ["8181"]);

    let writes = rig.fake.writes().len();
    let repeated = call(&rig, "ingress_setup", args);
    assert_eq!(repeated["edge"]["created"], false);
    assert_eq!(repeated["cloudflare"]["connector_created"], false);
    assert_eq!(rig.fake.writes().len(), writes);

    // Stage credentials independently of ingress setup. The fake does no authentication.
    const PRIVATE_VALUES: [&str; 4] = [
        "synthetic-dns-credential",
        "synthetic-embedded-auth",
        "synthetic-tunnel-credential",
        "synthetic-ingress-credential",
    ];
    for (name, key, value) in [
        ("edge", "TS_AUTHKEY", PRIVATE_VALUES[1]),
        ("tunnel", "TUNNEL_TOKEN", PRIVATE_VALUES[2]),
    ] {
        call(
            &rig,
            "service_secret_set",
            json!({"name":name, "key":key, "value":value}),
        );
    }
    // With no usable ingress credential, the route writes stay entirely local.
    dns_token_only(&rig);
    rig.fake.set_instance_status(PROJECT, "edge", "Running");
    rig.fake.set_instance_status(PROJECT, "tunnel", "Running");
    for (reach, hostname) in [
        ("public", "public.example.com"),
        ("tailnet", "edge.example.ts.net"),
        ("lan", "lan.example.com"),
        ("private", "private.example.com"),
    ] {
        let answer = add(&rig, hostname, "site", reach);
        assert_eq!(answer["reach"], reach);
        assert_eq!(answer["reloaded"], true);
    }
    call(
        &rig,
        "service_secret_set",
        json!({
            "name":"edge","key":"CLOUDFLARE_API_TOKEN","value":PRIVATE_VALUES[0]
        }),
    );
    call(
        &rig,
        "service_secret_set",
        json!({
            "name":"edge","key":"CLOUDFLARE_INGRESS_TOKEN","value":PRIVATE_VALUES[3]
        }),
    );

    // Independently create the two legacy arrangements that a viewer needs to see.
    call(
        &rig,
        "service_create",
        json!({"name":"edge-ts", "template":"tailscale", "start":false}),
    );
    call(
        &rig,
        "service_create",
        json!({"name":"legacy-tunnel", "template":"cloudflare-tunnel"}),
    );
    call(
        &rig,
        "service_create",
        json!({"name":"backend", "template":"nats"}),
    );
    call(
        &rig,
        "service_connect",
        json!({"from":"legacy-tunnel", "to":"backend"}),
    );
    let auth_url = "https://login.tailscale.com/a/synthetic";
    rig.fake.set_console_log(PROJECT, "edge", auth_url);
    rig.fake.set_console_log(PROJECT, "edge-ts", auth_url);

    let viewer = Caller {
        token_id: "viewer".into(),
        scope: Scope::Viewer,
        tools: None,
        limits: Default::default(),
    };
    let request_count = rig.fake.requests().len();
    let status = rig.handlers["ingress_status"]
        .call(json!({}), &viewer)
        .unwrap();
    let schema = (arca_api::verb("ingress_status").unwrap().result)();
    arca_api::conforms(&schema, &status).unwrap();
    assert!(
        rig.fake.requests()[request_count..]
            .iter()
            .all(|request| request.method == "GET")
    );
    assert_eq!(status["edge"]["state"], "running");
    assert_eq!(status["edge"]["lan_addresses"], json!([LISTEN]));
    assert_eq!(
        status["tailnet"],
        json!({"configured":true,"hostname":"edge","binding":"edge","state":"running"})
    );
    for reach in ["public", "tailnet", "lan", "private"] {
        let group = &status["routes"][reach];
        assert_eq!(group["count"], 1);
        assert_eq!(group["routes"][0]["reach"], reach);
    }
    assert_eq!(
        status["legacy_warnings"],
        json!([
            {"code":"standalone_tailscale", "service":"edge-ts"},
            {"code":"direct_tunnel_link", "service":"legacy-tunnel", "target":"backend"},
        ])
    );
    for key in ["api_token_set", "ingress_token_set", "tunnel_token_set"] {
        assert_eq!(status["cloudflare"][key], true);
    }
    let wire = status.to_string();
    for value in PRIVATE_VALUES.into_iter().chain([auth_url, "AuthURL"]) {
        assert!(!wire.contains(value));
    }
    for verb in ["ingress_setup", "ingress_sync"] {
        assert!(matches!(
            rig.handlers[verb].call(json!({}), &viewer),
            Err(CallError::Forbidden { .. })
        ));
    }
}

#[test]
fn incremental_setup_preserves_configuration_and_refuses_collisions_before_writing() {
    let (rig, _owner) = ingress_rig();
    assert_eq!(call(&rig, "ingress_status", json!({}))["configured"], false);
    call(
        &rig,
        "service_create",
        json!({"name":"occupied","template":"nats"}),
    );
    let writes = rig.fake.writes().len();
    for args in [
        json!({"edge_name":"occupied"}),
        json!({"cloudflare":{"account_id":ACCOUNT, "tunnel_id":TUNNEL, "connector_name":"occupied"}}),
        json!({"tailnet":{"hostname":"edge","TS_AUTHKEY":"synthetic"}}),
        json!({"cloudflare":{"account_id":ACCOUNT, "tunnel_id":TUNNEL, "TUNNEL_TOKEN":"synthetic"}}),
        json!({"CLOUDFLARE_API_TOKEN":"synthetic"}),
        json!({"tailnet_hostname":"edge", "tailnet":{"hostname":"other"}}),
        json!({"approval":"synthetic"}),
    ] {
        assert!(rig.call("ingress_setup", args).is_err());
        assert_eq!(rig.fake.writes().len(), writes);
    }
    let cf = approved_setup(&rig, json!({"edge_name":"gateway","cloudflare":config()}));
    assert_eq!(cf["tailnet"]["configured"], false);
    let both = call(
        &rig,
        "ingress_setup",
        json!({"tailnet":{"hostname":"webui"}}),
    );
    assert_eq!(both["edge"]["name"], "gateway");
    assert_eq!(both["tailnet"]["hostname"], "webui");
    assert_eq!(both["tailnet"]["binding"], "arca-webui-");
    assert_eq!(both["cloudflare"]["account_id"], ACCOUNT);
    let again = call(&rig, "ingress_setup", json!({"cloudflare":config()}));
    assert_eq!(again["tailnet"], both["tailnet"]);
    assert_eq!(again["cloudflare"]["connector_created"], false);
    let writes = rig.fake.writes().len();
    let wrong_name = rig
        .call("ingress_setup", json!({"edge_name":"different"}))
        .unwrap_err();
    assert!(
        matches!(wrong_name, CallError::Refused { message, .. } if message.contains("already has edge gateway"))
    );
    assert_eq!(rig.fake.writes().len(), writes);
}

#[test]
fn approved_setup_reuses_the_node_handler_and_preserves_existing_routes() {
    let (rig, _owner) = ingress_rig();
    let approved = approve_setup_proposal(
        &rig,
        &propose_setup(&rig, json!({"tailnet_hostname":"edge"})),
    );
    assert_eq!(call(&rig, "ingress_status", json!({}))["configured"], false);
    let actions = setup_executor(&rig);
    let mut tampered = approved.args.clone();
    tampered["edge_create"]["privatePort"]["address"] = json!("198.51.100.8");
    let error = actions
        .run(&approved.action, &tampered, &approved.grant)
        .unwrap_err();
    assert!(matches!(error, CallError::Refused { code, .. } if code == "NotApproved"));
    assert_eq!(rig.fake.instance_status(PROJECT, "edge"), None);
    let initial = actions
        .run(&approved.action, &approved.args, &approved.grant)
        .unwrap();
    assert_eq!(initial["edge"]["created"], true);
    assert_eq!(initial["tailnet"]["configured"], true);

    rig.fake.set_instance_status(PROJECT, "edge", "Running");
    let route = add(&rig, "edge.example.ts.net", "site", "tailnet");
    assert_eq!(route["reloaded"], true);
    reload(&rig);
    let expanded = call(&rig, "ingress_setup", json!({"cloudflare":config()}));
    assert_eq!(expanded["edge"]["created"], false);
    assert_eq!(expanded["tailnet"]["hostname"], "edge");
    assert_eq!(expanded["cloudflare"]["linked"], true);
    assert_eq!(expanded["caddy_reloaded"], true);
    let routes = call(&rig, "ingress_status", json!({}));
    assert_eq!(
        routes["routes"]["tailnet"]["routes"][0]["hostname"],
        "edge.example.ts.net"
    );
    assert!(files(&rig, EDGE_CONFIG_KEPT).contains("edge.example.ts.net {"));
}

#[test]
fn sync_refreshes_only_running_backends_and_keeps_failed_dns_removals_for_retry() {
    let (rig, _owner) = ingress_rig();
    approved_setup(
        &rig,
        json!({"tailnet_hostname":"edge","cloudflare":config()}),
    );
    dns_token_only(&rig);
    rig.fake.set_instance_status(PROJECT, "edge", "Running");
    add(&rig, "active.example.com", "site", "public");
    add(&rig, "gone.example.com", "site", "public");
    add(&rig, "offline.example.com", "offline", "lan");
    add(&rig, "edge.example.ts.net", "no-ip", "tailnet");
    add(&rig, "private.example.com", "site", "private");
    reload(&rig);
    let removed = call(&rig, "route_remove", json!({"hostname":"gone.example.com"}));
    assert_eq!(removed["cloudflareSynced"], false);

    let drifted = "203.0.113.46";
    rig.fake.set_instance_device(
        "other",
        "site",
        "eth0",
        json!({
            "type":"nic","name":"eth0","network":"br1","ipv4.address":drifted
        }),
    );
    rig.fake.set_instance_device(
        "other",
        "no-ip",
        "eth0",
        json!({
            "type":"nic","name":"eth0","network":"br1"
        }),
    );
    rig.fake.set_instance_status("other", "offline", "Stopped");
    reload(&rig);
    let synced = call(&rig, "ingress_sync", json!({}));
    assert_eq!(synced["routes_checked"], 4);
    assert_eq!(synced["routes_updated"], 2);
    assert_eq!(
        synced["routes_skipped"],
        json!([
            {"instance":"no-ip","project":"other","reason":"no_ipv4"},
            {"instance":"offline","project":"other","reason":"stopped"}
        ])
    );
    assert_eq!(synced["caddy_reloaded"], true);
    assert_eq!(synced["cloudflare_synced"], false);
    assert_eq!(synced["pending_dns_removals"], json!(["gone.example.com"]));
    assert!(
        synced["cloudflare_note"]
            .as_str()
            .unwrap()
            .contains("service_secret_set")
    );
    let routes = rig.service_config("edge").edge.unwrap();
    assert_eq!(
        routes
            .find("active.example.com")
            .unwrap()
            .address
            .to_string(),
        drifted
    );
    assert_eq!(
        routes
            .find("offline.example.com")
            .unwrap()
            .address
            .to_string(),
        APP_IP
    );
    let kept = files(&rig, EDGE_CONFIG_KEPT);
    assert_eq!(kept, files(&rig, EDGE_CONFIG));
    assert_eq!(
        kept.matches(&format!("reverse_proxy {drifted}:8000"))
            .count(),
        2
    );
    assert!(kept.contains("http://active.example.com:8181"));
    assert_eq!(kept.matches(":8181 {").count(), 1);

    reload(&rig);
    let repeated = call(&rig, "ingress_sync", json!({}));
    assert_eq!(repeated["routes_updated"], 0);
    assert_eq!(
        repeated["pending_dns_removals"],
        synced["pending_dns_removals"]
    );
}
