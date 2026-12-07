//! `arca-fc-helper`: the Firecracker launcher's root helper. It does one command of a fixed set and nothing else
//! (`docs/RUNNERS.md`, "The root helper"): the arguments are parsed into a command or refused before any action, and
//! every path comes from its root-owned settings file, `/etc/arca/firecracker.json` (`ARCA_FC_HELPER_SETTINGS`
//! names another only when the helper is not running as root, for tests).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use arca_fc_helper::{
    Command, SETTINGS_PATH, Settings, execute, set_umask, settings_file_is_roots,
};

fn main() {
    // Before anything else: the modes the helper makes are its own, never its caller's umask.
    set_umask();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match Command::parse(&args) {
        Ok(command) => command,
        Err(why) => {
            eprintln!("arca-fc-helper: refused: {why}");
            std::process::exit(2);
        }
    };
    let root = rustix::process::geteuid().is_root();
    let path = match std::env::var_os("ARCA_FC_HELPER_SETTINGS") {
        Some(path) if !root => PathBuf::from(path),
        _ => PathBuf::from(SETTINGS_PATH),
    };
    if root && let Err(why) = settings_file_is_roots(&path) {
        eprintln!("arca-fc-helper: refused: {why}");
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
    match execute(&settings, &command) {
        Ok(answer) => {
            if !answer.is_empty() {
                println!("{answer}");
            }
        }
        Err(why) => {
            eprintln!("arca-fc-helper: {}: {why}", args[0]);
            std::process::exit(1);
        }
    }
}
