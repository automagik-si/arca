use crate::{Failure, parse_flags};
use serde_json::{Value, json};

pub(crate) fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    let Some((action, rest)) = args.split_first() else {
        return Err(Failure::Usage("expected gpu-fabric serve or check".into()));
    };
    if !matches!(action.as_str(), "serve" | "check") {
        return Err(Failure::Usage("unknown gpu-fabric action".into()));
    }
    let flags = parse_flags(rest, &["config", "mode"], &[])
        .map_err(|_| Failure::Usage("invalid gpu-fabric option".into()))?;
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
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(crate::runtime_failure)?
        .block_on(arca_gpu_fabric::serve(config))
        .map_err(|msg| Failure::Runtime(msg.into()))?;
    Ok(None)
}
