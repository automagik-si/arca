use super::*;

const CANARY: &str = "privateSentinel";

fn clean(out: &Output) {
    for text in [stdout_text(out), stderr_text(out)] {
        assert!(!text.contains(CANARY));
        assert!(!text.contains("fixture-only"));
    }
}

#[test]
#[cfg(feature = "provider-reads")]
fn help_and_refusals_never_echo_input() {
    for group in ["provider", "absorb"] {
        for arg in ["--help", "-h"] {
            let help = arca().args([group, arg]).output().unwrap();
            assert!(help.status.success() && help.stderr.is_empty());
            assert!(stdout_text(&help).contains("--mock"));
        }
        for action in [
            "connect", "ensure", "scale", "release", "shadow", "cutover", "rollback", "retire",
            "apply", CANARY,
        ] {
            let out = arca()
                .args([group, action, "--mock", "--source", CANARY])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2));
            assert!(out.stdout.is_empty() && stderr_text(&out).contains("read-only"));
            clean(&out);
            assert!(verb(&format!("{group}_{action}")).is_none());
        }
    }
    for args in [
        vec!["absorb", "plan"],
        vec!["absorb", "plan", "--mock", "--tenant", CANARY],
        vec!["provider", "list", "--mock", "--privateSentinel"],
        vec!["provider", "observe", "--mock", "--source", "west"],
    ] {
        let out = arca().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        clean(&out);
    }
}

#[test]
fn served_reads_are_scoped_and_start_no_provider() {
    let scratch = Scratch::new("reads");
    let rig = rig(&scratch);
    let hashes = token_dir(&scratch, "tokens");
    token_dir(&scratch, "state");
    let path = write_config(&scratch, "node.json", &config(&scratch, rig.shim.socket()));
    for (id, scope, tenant) in [
        ("first", "operator", "abcdefgh"),
        ("second", "operator", "ijklmnop"),
        ("reader", "viewer", "abcdefgh"),
    ] {
        let out = arca()
            .args([
                "token",
                "mint",
                "--scope",
                scope,
                "--id",
                id,
                "--tenant",
                tenant,
                "--hash-dir",
            ])
            .arg(&hashes)
            .arg("--out")
            .arg(scratch.at(id))
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr_text(&out));
    }
    let node = Node(serve_command(&path).stdout(Stdio::null()).spawn().unwrap());
    assert!(wait_for_socket(&scratch.at("arca.sock")));
    let no_plugin = || {
        #[cfg(target_os = "linux")]
        for task in fs::read_dir(format!("/proc/{}/task", node.id()))
            .unwrap()
            .flatten()
        {
            let children = fs::read_to_string(task.path().join("children")).unwrap_or_default();
            for pid in children.split_whitespace() {
                let command = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                assert!(!String::from_utf8_lossy(&command).contains("arca-provider"));
            }
        }
    };
    no_plugin();
    let call = |id: &str, name: &str, args: Value| {
        let out = arca()
            .args(["call", name, "--config"])
            .arg(&path)
            .arg("--token-file")
            .arg(scratch.at(id))
            .arg("--args")
            .arg(args.to_string())
            .output()
            .unwrap();
        clean(&out);
        out
    };
    assert!(call("reader", "arca_status", json!({})).status.success());
    #[cfg(not(feature = "provider-reads"))]
    {
        let out = call("first", "absorb_plan", json!({"mock":true}));
        assert_eq!(out.status.code(), Some(3));
        assert!(stdout_text(&out).contains("not_found"));
        assert_eq!(
            arca()
                .args(["provider", "list", "--mock"])
                .status()
                .unwrap()
                .code(),
            Some(2)
        );
    }
    #[cfg(feature = "provider-reads")]
    {
        let ok = |id: &str, name: &str| {
            let reply = call(id, name, json!({"mock":true}));
            assert!(
                reply.status.success(),
                "{name} {} {}",
                stdout_text(&reply),
                stderr_text(&reply)
            );
            let mut content: Value = serde_json::from_slice(&reply.stdout).unwrap();
            content.as_object_mut().unwrap().remove("watchOnly");
            conforming(name, &content);
            content
        };
        for name in arca_api::verbs::PROVIDER_READS {
            let (group, action) = name.split_once('_').unwrap();
            let help = arca().args([group, action, "--help"]).output().unwrap();
            assert!(help.status.success() && help.stderr.is_empty());
            let cli = arca()
                .args([group, action, "--mock", "--tenant", "abcdefgh"])
                .env("ARCA_TOKEN_FILE", CANARY)
                .output()
                .unwrap();
            clean(&cli);
            assert!(cli.status.success(), "{}", stderr_text(&cli));
            let mcp = ok("first", name);
            assert_eq!(cli.stdout, format!("{mcp}\n").as_bytes(), "{name}");
            if name != "absorb_status" {
                assert_eq!(
                    call("reader", name, json!({"mock":true})).status.code(),
                    Some(4)
                );
            }
            assert_eq!(
                call("first", name, json!({"mock":true,"tenant":"ijklmnop"}))
                    .status
                    .code(),
                Some(3)
            );
            for args in [
                json!({}),
                json!({"mock":false}),
                json!({"mock":true,"node":CANARY}),
                json!({"mock":true,(CANARY):CANARY}),
            ] {
                assert_eq!(call("first", name, args).status.code(), Some(3));
            }
        }
        assert_eq!(
            ok("reader", "absorb_status"),
            json!({"mock":true,"progress":{"event":"inventory_complete","complete":true}})
        );
        assert_eq!(ok("first", "provider_list")["sources"], json!(["east"]));
        assert_eq!(ok("second", "provider_list")["sources"], json!(["west"]));
        for name in [
            "provider_quote",
            "provider_observe",
            "absorb_discover",
            "absorb_plan",
        ] {
            assert_eq!(
                call("first", name, json!({"mock":true,"source":"west"}))
                    .status
                    .code(),
                Some(3)
            );
        }
        let first = ok("first", "absorb_plan");
        let second = ok("second", "absorb_plan");
        assert_eq!(second["plan"]["inventory"]["scope"]["tenant"], "ijklmnop");
        assert_ne!(
            first["envelope"]["plan_digest"],
            second["envelope"]["plan_digest"]
        );
        assert_eq!(
            first["plan"]["inventory"],
            ok("first", "absorb_discover")["inventory"]
        );
        let plan: arca_provider::planner::AbsorbPlan =
            serde_json::from_value(first["plan"].clone()).unwrap();
        assert_eq!(
            plan.canonical().unwrap(),
            first["plan"].to_string().as_bytes()
        );
        assert_eq!(
            plan.digest().unwrap().to_hex(),
            first["envelope"]["plan_digest"]
        );
        assert_eq!(
            plan.proof.monthly_saved(),
            arca_provider::wire::Field::Known(68)
        );
        assert_eq!(
            first["progress"],
            json!({"event":"inventory_complete","complete":true})
        );
        assert_eq!(first["envelope"]["signature"].as_array().unwrap().len(), 64);
    }
    no_plugin();
}

#[test]
fn help_lists_only_enabled_reads() {
    let enabled = cfg!(feature = "provider-reads");
    let help = arca().arg("--help").output().unwrap();
    let call = arca().arg("call").output().unwrap();
    for name in arca_api::verbs::PROVIDER_READS {
        assert_eq!(
            stdout_text(&help).contains(&name.replace('_', " ")),
            enabled
        );
        assert_eq!(stderr_text(&call).contains(name), enabled);
    }
}
