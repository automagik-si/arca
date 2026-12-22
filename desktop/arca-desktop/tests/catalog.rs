//! The apps the launcher lists, from what a node answers. The fixtures are an Alex and an Automagik service made from
//! the node's `templates/alex.json` and `templates/automagik.json`; both conform to arca-api's `service_list` and
//! `route_list` result schemas.

use arca_desktop::catalog::{self, AppId, NodeView, safe_url};
use arca_desktop::config::{self, Config};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn view() -> NodeView {
    NodeView {
        label: "hx470".into(),
        tailnet: Some("example".into()),
        lan_host: None,
    }
}

#[test]
fn alex_opens_at_its_route() {
    let apps = catalog::from_node(
        &view(),
        &fixture("hx470.service_list.json"),
        &fixture("hx470.route_list.json"),
    )
    .unwrap();
    let alex = apps
        .iter()
        .find(|a| a.id == AppId("hx470/alex".into()))
        .unwrap();
    assert_eq!(alex.title, "Alex");
    assert_eq!(alex.url.as_deref(), Some("https://alex.example.test/"));
}

#[test]
fn automagik_opens_at_its_published_dash() {
    let apps = catalog::from_node(
        &view(),
        &fixture("hx470.service_list.json"),
        &fixture("hx470.route_list.json"),
    )
    .unwrap();
    let automagik = apps
        .iter()
        .find(|a| a.id == AppId("hx470/automagik".into()))
        .unwrap();
    assert_eq!(automagik.title, "Automagik");
    assert_eq!(
        automagik.url.as_deref(),
        Some("https://arca-automagik.example.ts.net:8443/")
    );
}

#[test]
fn a_service_with_no_address_is_listed_and_not_openable() {
    let apps = catalog::from_node(
        &view(),
        &fixture("hx470.service_list.json"),
        &fixture("hx470.route_list.json"),
    )
    .unwrap();
    let omni = apps
        .iter()
        .find(|a| a.id == AppId("hx470/omni-api".into()))
        .unwrap();
    assert_eq!(omni.url, None);
}

#[test]
fn no_tailnet_name_means_no_guessed_dash_address() {
    let mut v = view();
    v.tailnet = None;
    let apps = catalog::from_node(&v, &fixture("hx470.service_list.json"), &Value::Null).unwrap();
    assert!(apps.iter().all(|a| a.url.is_none()), "{apps:?}");
}

#[test]
fn a_lan_port_opens_at_the_configured_host() {
    let services = json!({"services": [{"name": "workit", "template": "workit", "state": "running", "lanPort": 18080}]});
    let v = NodeView {
        label: "n".into(),
        tailnet: None,
        lan_host: Some("192.0.2.5".into()),
    };
    let apps = catalog::from_node(&v, &services, &Value::Null).unwrap();
    assert_eq!(apps[0].url.as_deref(), Some("http://192.0.2.5:18080/"));
}

#[test]
fn a_tailnet_route_is_preferred_to_a_public_one() {
    let services = json!({"services": [{"name": "a", "template": "", "state": "running"}]});
    let routes = json!({"routes": [
        {"instance": "a", "url": "https://a.public.test/", "reach": "public"},
        {"instance": "a", "url": "https://a.tail.test/", "reach": "tailnet"}
    ]});
    let apps = catalog::from_node(&view(), &services, &routes).unwrap();
    assert_eq!(apps[0].url.as_deref(), Some("https://a.tail.test/"));
}

#[test]
fn the_structured_content_of_a_reply_is_read() {
    let wrapped = json!({"structuredContent": fixture("hx470.service_list.json")});
    let apps = catalog::from_node(&view(), &wrapped, &Value::Null).unwrap();
    assert_eq!(apps.len(), 3);
}

#[test]
fn unsafe_addresses_are_refused() {
    assert_eq!(
        safe_url("https://alex.example.test/"),
        Some("https://alex.example.test/".into())
    );
    assert_eq!(
        safe_url("http://127.0.0.1:7700/"),
        Some("http://127.0.0.1:7700/".into())
    );
    for bad in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://user:pw@host/",
        "https:///x",
        "https://a b/",
        "ftp://x/",
    ] {
        assert_eq!(safe_url(bad), None, "{bad}");
    }
}

#[test]
fn a_node_label_with_a_slash_is_refused() {
    let v = NodeView {
        label: "a/b".into(),
        ..Default::default()
    };
    assert!(catalog::from_node(&v, &json!({"services": []}), &Value::Null).is_err());
}

#[test]
fn the_default_config_sets_no_shortcut_and_no_source() {
    assert_eq!(config::parse("{}").unwrap(), Config::default());
    assert_eq!(Config::default().shortcut, None);
}

#[test]
fn the_config_refuses_unknown_keys_and_empty_commands() {
    assert!(config::parse(r#"{"shortcutt": "cmd+k"}"#).is_err());
    assert!(config::parse(r#"{"nodes": [{"label": "n", "command": []}]}"#).is_err());
    assert!(config::parse(r#"{"shortcut": " "}"#).is_err());
}

#[test]
fn a_node_command_gets_the_verb_appended_and_a_failing_node_costs_only_its_apps() {
    let cfg = config::parse(
        r#"{
            "nodes": [
                {"label": "hx470", "command": ["arca", "call"], "tailnet": "example"},
                {"label": "down", "command": ["ssh", "down", "arca", "call"]}
            ],
            "apps": [{"id": "local/notes", "title": "Notes", "url": "http://127.0.0.1:8080/"}]
        }"#,
    )
    .unwrap();
    let calls = std::cell::RefCell::new(Vec::new());
    let loaded = config::load_apps_with(&cfg, &|argv: &[String]| {
        calls.borrow_mut().push(argv.join(" "));
        match argv.join(" ").as_str() {
            "arca call service_list" => Ok(fixture("hx470.service_list.json")),
            "arca call route_list" => Ok(fixture("hx470.route_list.json")),
            _ => Err("unreachable".into()),
        }
    });
    assert_eq!(
        calls.into_inner(),
        [
            "arca call service_list",
            "arca call route_list",
            "ssh down arca call service_list"
        ]
    );
    let ids: Vec<_> = loaded.apps.iter().map(|a| a.id.0.as_str()).collect();
    assert_eq!(
        ids,
        [
            "local/notes",
            "hx470/alex",
            "hx470/automagik",
            "hx470/omni-api"
        ]
    );
    assert_eq!(loaded.problems.len(), 1);
    assert!(
        loaded.problems[0].starts_with("down: service_list"),
        "{:?}",
        loaded.problems
    );
}

#[test]
fn a_configured_app_with_an_unsafe_address_is_refused() {
    let cfg =
        config::parse(r#"{"apps": [{"id": "x", "title": "X", "url": "javascript:1"}]}"#).unwrap();
    let loaded = config::load_apps_with(&cfg, &|_: &[String]| unreachable!());
    assert!(loaded.apps.is_empty());
    assert_eq!(loaded.problems.len(), 1);
}

#[test]
fn a_route_to_a_same_named_instance_in_another_project_is_not_the_services() {
    let services = json!({"services": [{"name": "alex", "template": "alex", "state": "running"}]});
    let routes = json!({"routes": [
        {"instance": "alex", "project": "tenant-x", "url": "https://other.test/", "reach": "tailnet"},
        {"instance": "alex", "project": "arcak-svc", "url": "https://alex.example.test/", "reach": "public"}
    ]});
    let apps = catalog::from_node(&view(), &services, &routes).unwrap();
    assert_eq!(apps[0].url.as_deref(), Some("https://alex.example.test/"));
}

#[test]
fn a_published_node_name_that_is_not_a_host_label_gives_no_address() {
    for node in ["evil.test/x?", "a.b", "-a", "", "a b"] {
        let services = json!({"services": [{"name": "s", "template": "", "state": "running",
            "published": {"reach": "tailnet", "node": node, "port": 8443}}]});
        let apps = catalog::from_node(&view(), &services, &Value::Null).unwrap();
        assert_eq!(apps[0].url, None, "{node:?}");
    }
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

#[test]
fn a_command_s_json_answer_is_read() {
    let v = config::run(
        &argv(&["sh", "-c", r#"printf '{"services": []}'"#]),
        std::time::Duration::from_secs(5),
    );
    assert_eq!(v.unwrap(), json!({"services": []}));
}

#[test]
fn a_failing_command_says_its_first_error_line() {
    let e = config::run(
        &argv(&["sh", "-c", "echo nope >&2; exit 3"]),
        std::time::Duration::from_secs(5),
    )
    .unwrap_err();
    assert!(e.contains("nope"), "{e}");
}

#[test]
fn a_command_that_never_answers_is_killed_at_the_limit() {
    let started = std::time::Instant::now();
    let e = config::run(&argv(&["sleep", "30"]), std::time::Duration::from_secs(1)).unwrap_err();
    assert!(e.starts_with("no answer"), "{e}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn a_process_left_holding_the_pipes_does_not_stall_the_load() {
    // As an ssh control master would: the command exits, a child keeps both pipes open for 30 seconds.
    let started = std::time::Instant::now();
    let r = config::run(
        &argv(&["sh", "-c", "sleep 30 & echo '{}'"]),
        std::time::Duration::from_secs(2),
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn a_process_left_holding_only_stderr_does_not_cost_the_answer() {
    let started = std::time::Instant::now();
    let r = config::run(
        &argv(&["sh", "-c", r#"sleep 30 >/dev/null & echo '{"ok": true}'"#]),
        std::time::Duration::from_secs(2),
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(r.unwrap(), json!({"ok": true}));
}
