//! Offline reads only. Do not echo unrecognized arguments or accept a plugin path.
use crate::{Failure, parse_flags, provider_reads, usage_of};
use serde_json::{Value, json};

pub fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    read("provider", args)
}

pub(super) fn read(group: &str, args: &[String]) -> Result<Option<Value>, Failure> {
    let help = |action| {
        for line in usage_of(group, action) {
            println!("arca {}", line.trim_start());
        }
        println!("Offline, read-only fixtures. Use abcdefgh (east, default) or ijklmnop (west).");
        Ok(None)
    };
    if args.is_empty() || matches!(args, [flag] if flag == "--help" || flag == "-h") {
        return help(None);
    }
    let action = &args[0];
    let name = format!("{group}_{action}");
    let Some(&name) = arca_api::verbs::PROVIDER_READS.iter().find(|&&n| n == name) else {
        return Err(Failure::Usage(format!(
            "unsupported {group} action. Only read-only actions are available. See arca {group} --help"
        )));
    };
    if matches!(&args[1..], [flag] if flag == "--help" || flag == "-h") {
        return help(Some(action));
    }
    let flags = parse_flags(&args[1..], &["tenant", "source"], &["mock"])
        .map_err(|_| Failure::Usage("unexpected argument for an offline read".into()))?;
    if !flags.switch("mock") {
        return Err(Failure::Usage(
            "--mock is required for offline reads".into(),
        ));
    }
    let mut input = json!({"mock":true});
    for key in ["tenant", "source"] {
        if let Some(value) = flags.value(key) {
            input[key] = json!(value);
        }
    }
    provider_reads::run(name, input).map(Some).map_err(|_| {
        Failure::Refused("offline read refused. Check the fixture tenant and source".into())
    })
}
