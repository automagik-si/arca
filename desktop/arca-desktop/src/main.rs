//! `arca-desktop [--config <file>]` runs the menu bar launcher (macOS).
//! `arca-desktop --list [--config <file>]` prints the apps and their addresses as JSON, with no window.
//! `arca-desktop --resolve <words> [--config <file>]` prints the rows the launcher would show for those words.
//! `arca-desktop --check-config [--config <file>]` reads the config and says whether it is valid.

use std::path::PathBuf;
use std::process::ExitCode;

use arca_desktop::config;
use arca_desktop::launcher::{Launcher, Prior};

#[cfg(target_os = "macos")]
mod shell;

enum Mode {
    Run,
    List,
    Resolve(String),
    Check,
    /// Test only: drive the real shell through a fixed sequence and write what happened to this file.
    Smoke(PathBuf),
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: arca-desktop [--list | --resolve <words> | --check-config] [--config <file>]"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut mode = Mode::Run;
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--list" => mode = Mode::List,
            "--check-config" => mode = Mode::Check,
            "--smoke" => match args.next() {
                Some(report) => mode = Mode::Smoke(PathBuf::from(report)),
                None => return usage(),
            },
            "--resolve" => match args.next() {
                Some(words) => mode = Mode::Resolve(words),
                None => return usage(),
            },
            "--config" => match args.next() {
                Some(p) => path = Some(PathBuf::from(p)),
                None => return usage(),
            },
            "-h" | "--help" => {
                println!(
                    "usage: arca-desktop [--list | --resolve <words> | --check-config] [--config <file>]"
                );
                return ExitCode::SUCCESS;
            }
            _ => return usage(),
        }
    }
    let Some(path) = path.or_else(config::default_path) else {
        eprintln!(
            "arca-desktop: no config path: set HOME or ARCA_DESKTOP_CONFIG, or pass --config"
        );
        return ExitCode::FAILURE;
    };
    let cfg = match config::load(&path) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("arca-desktop: {e}");
            return ExitCode::FAILURE;
        }
    };
    match mode {
        Mode::Check => {
            println!(
                "{}: valid, {} node(s), {} configured app(s), shortcut {}",
                path.display(),
                cfg.nodes.len(),
                cfg.apps.len(),
                cfg.shortcut.as_deref().unwrap_or("none")
            );
            ExitCode::SUCCESS
        }
        Mode::List => {
            let loaded = config::load_apps(&cfg);
            for problem in &loaded.problems {
                eprintln!("arca-desktop: {problem}");
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&loaded.apps).expect("apps serialize")
            );
            ExitCode::SUCCESS
        }
        Mode::Resolve(words) => {
            let loaded = config::load_apps(&cfg);
            for problem in &loaded.problems {
                eprintln!("arca-desktop: {problem}");
            }
            let mut launcher: Launcher<u64, ()> = Launcher::new(loaded.apps);
            launcher.show(Prior::Nothing);
            launcher.set_query(&words);
            let out =
                serde_json::json!({ "selected": launcher.selected(), "rows": launcher.entries() });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).expect("rows serialize")
            );
            ExitCode::SUCCESS
        }
        Mode::Run => run(path, cfg, None),
        Mode::Smoke(report) => run(path, cfg, Some(report)),
    }
}

#[cfg(target_os = "macos")]
fn run(path: PathBuf, cfg: config::Config, smoke: Option<PathBuf>) -> ExitCode {
    shell::run(path, cfg, smoke)
}

#[cfg(not(target_os = "macos"))]
fn run(_path: PathBuf, _cfg: config::Config, _smoke: Option<PathBuf>) -> ExitCode {
    eprintln!(
        "arca-desktop: the launcher window runs on macOS only; --list, --resolve and --check-config work here"
    );
    ExitCode::FAILURE
}
