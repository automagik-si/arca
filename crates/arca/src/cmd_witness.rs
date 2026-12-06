//! Standalone witness commands using the node Link identity and pairing protocol.
use crate::{Does, Failure, Flags, cmd_link, parse_flags, unknown_word};
use arca_link::{Config, Network, State};
use arca_witness::{LeaseStatus, read_lease, verify_lease};
use serde_json::{Value, json};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use tokio::signal::unix::{SignalKind, signal};

pub fn witness(args: &[String]) -> Result<Option<Value>, Failure> {
    let actions = ["serve", "pair", "status", "verify"];
    let (action, args) = match args.split_first() {
        Some((action, args)) if actions.contains(&action.as_str()) => (action.as_str(), args),
        other => {
            return Err(unknown_word(
                "a witness action",
                other.map(|(action, _)| action.as_str()),
                &actions,
            ));
        }
    };
    if action == "verify" {
        let flags = parse_flags(args, &["lease-file", "witness-id"], &[])?;
        let path = flags.required("lease-file")?;
        let witness = flags.required("witness-id")?;
        let file =
            fs::File::open(path).map_err(|_| Failure::Runtime("cannot open lease file".into()))?;
        let lease = read_lease(file).map_err(failure)?;
        verify_lease(witness, &lease).map_err(failure)?;
        return Ok(Some(
            json!({"valid": true, "witnessNodeId": witness, "epoch": lease.epoch}),
        ));
    }

    let flags = match action {
        "serve" => parse_flags(
            args,
            &["state-dir", "config", "name", "port"],
            &["local-only"],
        )?,
        "pair" => parse_flags(args, &["state-dir", "config", "minutes"], &[])?,
        _ => parse_flags(args, &["state-dir", "config"], &[])?,
    };
    if flags.value("state-dir").is_some() && flags.value("config").is_some() {
        return Err(Failure::Usage(
            "--state-dir and --config are mutually exclusive".into(),
        ));
    }
    let port = number::<u16>(&flags, "port", 1, 65535)?;
    let minutes = number::<u64>(&flags, "minutes", 1, 60)?;
    let (dir, mut config) = if let Some(dir) = flags.value("state-dir") {
        (PathBuf::from(dir), Config::default())
    } else {
        let (_, config) = match action {
            "pair" => crate::load_node_config_to(&flags, Does::Acts),
            "serve" => crate::load_config_to(&flags, Does::Acts),
            _ => crate::load_config_to(&flags, Does::Reads),
        }?;
        let link = config.link_config();
        (config.state_dir, link)
    };
    match action {
        "status" => status(&dir).map(Some),
        "pair" => {
            let state = State::open(dir).map_err(cmd_link::failure)?;
            if !LeaseStatus::running(&state).map_err(failure)? {
                return Err(Failure::Runtime("witness serve is not running".into()));
            }
            let output = state
                .pair(minutes.or(config.pair_minutes).unwrap_or(10))
                .map_err(cmd_link::failure)?;
            eprint!(
                "{}",
                arca_link::qr(&output.link).map_err(cmd_link::failure)?
            );
            Ok(Some(json!(output)))
        }
        _ => {
            config.name = flags.value("name").map(str::to_owned).or(config.name);
            config.port = port.or(config.port);
            config.local_only |= flags.switch("local-only");
            config.forward.clear();
            config.check().map_err(cmd_link::failure)?;
            serve(State::new(dir).map_err(cmd_link::failure)?, config)?;
            Ok(None)
        }
    }
}

fn number<T: std::str::FromStr + PartialOrd + std::fmt::Display>(
    flags: &Flags,
    name: &str,
    min: T,
    max: T,
) -> Result<Option<T>, Failure> {
    flags
        .value(name)
        .map(|value| {
            value
                .parse::<T>()
                .ok()
                .filter(|number| (&min..=&max).contains(&number))
                .ok_or_else(|| {
                    Failure::Usage(format!(
                        "--{name} must be a whole number from {min} to {max}"
                    ))
                })
        })
        .transpose()
}

fn status(dir: &Path) -> Result<Value, Failure> {
    match fs::metadata(dir) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(json!({"running": false, "witnessNodeId": null, "peers": [], "leases": []}));
        }
        Err(err) => return Err(failure(err)),
    }
    let state = State::open(dir).map_err(cmd_link::failure)?;
    let id = state
        .existing_id()
        .map_err(cmd_link::failure)?
        .map(|id| id.to_string());
    let peers: Vec<_> = state.peers().map_err(cmd_link::failure)?
        .into_iter()
        .map(|peer| json!({"id": peer.id, "name": peer.name, "paired": peer.paired, "seen": peer.seen}))
        .collect();
    let leases = LeaseStatus::read(&state, id.as_deref()).map_err(failure)?;
    let running = LeaseStatus::running(&state).map_err(failure)?;
    Ok(json!({"running": running, "witnessNodeId": id, "peers": peers, "leases": leases}))
}

fn serve(state: State, config: Config) -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failure)?;
    runtime.block_on(async {
        let mut terminate = signal(SignalKind::terminate()).map_err(failure)?;
        let mut interrupt = signal(SignalKind::interrupt()).map_err(failure)?;
        let network = if config.local_only {
            Network::local()
        } else {
            Network::N0
        };
        let mut link = arca_witness::serve(state, config, network)
            .await
            .map_err(failure)?;
        println!(
            "{}",
            json!({"running": true, "witnessNodeId": link.endpoint().id().to_string()})
        );
        tokio::select! {
            _ = terminate.recv() => {},
            _ = interrupt.recv() => {},
            _ = link.stopped() => return Err(Failure::Runtime("witness serve stopped".into())),
        }
        link.shutdown().await;
        Ok(())
    })
}

fn failure(error: impl std::fmt::Display) -> Failure {
    Failure::Runtime(error.to_string())
}
