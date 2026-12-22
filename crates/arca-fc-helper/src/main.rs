//! `arca-fc-helper`: the Firecracker launcher's root helper. It does one command of a fixed set and nothing else
//! (`docs/RUNNERS.md`, "The root helper"): the arguments are parsed into a command or refused before any action, and
//! every path comes from its root-owned settings file, `/etc/arca/firecracker.json` (`ARCA_FC_HELPER_SETTINGS`
//! names another only when the helper is not running as root, for tests).

#![forbid(unsafe_code)]

use arca_fc_helper::{
    Command, HelperStore, SETTINGS_PATH, Settings, execute, set_umask, settings_file_is_roots,
    settings_override, settings_path,
};
use std::io::ErrorKind;
use std::path::Path;

fn main() {
    // Before anything else: the modes the helper makes are its own, never its caller's umask.
    set_umask();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Which release this file is of. Not `Automagik Arca <version>`: Arca's updater replaces the programs that say that.
    if args == ["--version"] {
        println!("arca-fc-helper {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args == ["capture-console"] && !rustix::process::geteuid().is_root() {
        std::process::exit(i32::from(
            arca_fc_helper::workspace::capture_console().is_err(),
        ));
    }
    let command = match Command::parse(&args) {
        Ok(command) => command,
        Err(why) => {
            eprintln!("arca-fc-helper: refused: {why}");
            std::process::exit(2);
        }
    };
    let root = rustix::process::geteuid().is_root();
    let path = settings_path(root, settings_override());
    if command == Command::Store {
        let reply = store(root, &path);
        println!("{}", serde_json::to_string(&reply).expect("store reply"));
        return;
    }
    if root && let Err(why) = settings_file_is_roots(&path) {
        eprintln!("arca-fc-helper: refused: {}: {why}", path.display());
        std::process::exit(2);
    }
    let settings = match Settings::read(&path) {
        Ok(settings) => settings,
        Err(why) => {
            eprintln!("arca-fc-helper: {why}");
            std::process::exit(2);
        }
    };
    if let Err(why) = settings.check() {
        eprintln!("arca-fc-helper: refused: {why}");
        std::process::exit(2);
    }
    use arca_fc_helper::workspace::{self, EXTERNAL_LAUNCH_REFUSED, ExternalLaunchError};
    let result = match &command {
        Command::Workspace(cmd) => workspace::execute(&settings, cmd),
        _ => execute(&settings, &command).map_err(ExternalLaunchError::Failed),
    };
    match result {
        Ok(answer) => {
            if !answer.is_empty() {
                println!("{answer}");
            }
        }
        Err(why) => {
            let code = match why {
                ExternalLaunchError::Refused(_) => EXTERNAL_LAUNCH_REFUSED,
                ExternalLaunchError::Failed(_) => 1,
            };
            eprintln!("arca-fc-helper: {}: {}", args[0], why.into_inner());
            std::process::exit(code);
        }
    }
}

fn store(root: bool, path: &Path) -> HelperStore {
    if root && let Err(error) = settings_file_is_roots(path) {
        return if error.kind() == ErrorKind::NotFound && path == Path::new(SETTINGS_PATH) {
            HelperStore::MissingSystemSettings
        } else {
            HelperStore::Unavailable
        };
    }
    HelperStore::from_settings(path, std::fs::read(path))
}
