use crate::{Failure, parse_flags};
use serde_json::{Value, json};

pub(crate) fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    let Some((action, rest)) = args.split_first() else {
        return Err(Failure::Usage(
            "expected gpu-fabric serve, check, watchdog or watchdog-check".into(),
        ));
    };
    match action.as_str() {
        "serve" | "check" => gateway(action, rest),
        "watchdog" | "watchdog-check" => watchdog(action, rest),
        _ => Err(Failure::Usage("unknown gpu-fabric action".into())),
    }
}

fn invalid_option(_: Failure) -> Failure {
    Failure::Usage("invalid gpu-fabric option".into())
}

fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(crate::runtime_failure)
}

fn gateway(action: &str, rest: &[String]) -> Result<Option<Value>, Failure> {
    let flags = parse_flags(rest, &["config", "mode"], &[]).map_err(invalid_option)?;
    let load = if action == "serve" {
        arca_gpu_fabric::Config::load_for_serve
    } else {
        arca_gpu_fabric::Config::load
    };
    let config = load(flags.required("config")?).map_err(|msg| Failure::Config(msg.into()))?;
    match flags.value("mode") {
        None => {}
        Some("mock") if config.is_mock() => {}
        _ => {
            return Err(Failure::Config(
                "mock mode requires mock burst providers".into(),
            ));
        }
    }
    if action == "check" {
        return Ok(Some(json!({"valid": true})));
    }
    runtime()?
        .block_on(arca_gpu_fabric::serve(config))
        .map_err(|msg| Failure::Runtime(msg.into()))?;
    Ok(None)
}

fn watchdog(action: &str, rest: &[String]) -> Result<Option<Value>, Failure> {
    let switches: &[&str] = if action == "watchdog" { &["once"] } else { &[] };
    let flags = parse_flags(rest, &["config"], switches).map_err(invalid_option)?;
    let config = arca_gpu_fabric::WatchdogConfig::load(flags.required("config")?)
        .map_err(|msg| Failure::Config(msg.into()))?;
    if action == "watchdog-check" {
        return Ok(Some(json!({"valid": true})));
    }
    let runtime = runtime()?;
    let failed = |msg: &str| Failure::Runtime(msg.into());
    if !flags.switch("once") {
        let watch = arca_gpu_fabric::watch(config, |summary| println!("{summary}"));
        runtime.block_on(watch).map_err(failed)?;
        return Ok(None);
    }
    let summary = runtime
        .block_on(arca_gpu_fabric::watch_once(config))
        .map_err(failed)?;
    if summary["problems"] == json!([]) {
        Ok(Some(summary))
    } else {
        // The summary still goes to stdout, and the exit code fails the timer's unit.
        Err(Failure::Tool(summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn run(args: &[&str]) -> Result<Option<Value>, Failure> {
        command(&args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn watchdog_actions_take_their_own_options() {
        for args in [
            &[][..],
            &["watch"],
            &["watchdog"],
            &["watchdog-check"],
            &["watchdog", "--config"],
            &["watchdog", "--config", "x", "--mode", "mock"],
            &["watchdog", "--config", "x", "--once", "--once"],
            &["watchdog-check", "--config", "x", "--once"],
            &["serve", "--config", "x", "--once"],
        ] {
            assert!(matches!(run(args), Err(Failure::Usage(_))), "{args:?}");
        }
        for action in ["watchdog", "watchdog-check"] {
            let missing = run(&[action, "--config", "/nonexistent/watchdog.json"]);
            assert!(matches!(missing, Err(Failure::Config(_))), "{action}");
        }
    }

    #[test]
    fn a_check_calls_nothing_and_one_pass_prints_its_summary() {
        let dir = std::env::temp_dir().join(format!("watchdog-cli-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let (config, token) = (dir.join("watchdog.json"), dir.join("token"));
        fs::write(&token, "fixture-provider-token").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
        // Nothing listens on the discard port, so a pass can reach neither side.
        let settings = json!({"fabricStatusUrl":"http://127.0.0.1:9/_arca/fabric/status",
            "apiBase":"http://127.0.0.1:9/v1","statePath":dir.join("state"),"tokenFile":token,
            "markerPrefix":"fabric-00000000-0000-4000-8000-000000000001-"});
        fs::write(&config, settings.to_string()).unwrap();
        let config = config.to_str().unwrap();
        let checked = run(&["watchdog-check", "--config", config]);
        assert_eq!(checked.ok().flatten(), Some(json!({"valid":true})));
        assert!(!dir.join("state").exists());
        let Err(Failure::Tool(summary)) = run(&["watchdog", "--config", config, "--once"]) else {
            panic!("an unreachable Verda must fail the run");
        };
        assert_eq!(summary["fabric_healthy"], false);
        assert_eq!(summary["problems"], json!(["provider unavailable"]));
        assert!(dir.join("state").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
