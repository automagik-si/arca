//! The config: where the apps come from, and the optional shortcut. With no config file there are no apps and no
//! shortcut; the menu bar item still opens the launcher.
//!
//! ```json
//! {
//!   "shortcut": null,
//!   "nodes": [{ "label": "hx470", "command": ["ssh", "hx470", "arca", "call"], "tailnet": "example" }],
//!   "apps": [{ "id": "local/notes", "title": "Notes", "url": "http://127.0.0.1:8080/" }]
//! }
//! ```
//!
//! A node's `command` is run with the verb appended (`service_list`, then `route_list`) and must print the node's JSON
//! answer. It is the person's own `arca call`, locally or over ssh, and reads its token where `arca call` reads it: no
//! token is ever written in this file or put on a command line by the launcher.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use crate::catalog::{self, App, CatalogError, ConfiguredApp, NodeView};

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// A global shortcut that toggles the launcher, as `cmd+alt+space`. None, the default, registers nothing.
    #[serde(default)]
    pub shortcut: Option<String>,
    #[serde(default)]
    pub nodes: Vec<NodeSource>,
    #[serde(default)]
    pub apps: Vec<ConfiguredApp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeSource {
    pub label: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub tailnet: Option<String>,
    #[serde(default)]
    pub lan_host: Option<String>,
}

impl NodeSource {
    pub fn view(&self) -> NodeView {
        NodeView {
            label: self.label.clone(),
            tailnet: self.tailnet.clone(),
            lan_host: self.lan_host.clone(),
        }
    }
}

/// `ARCA_DESKTOP_CONFIG`, or `~/Library/Application Support/Arca Desktop/config.json` on a Mac and
/// `~/.config/arca-desktop/config.json` elsewhere.
pub fn default_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("ARCA_DESKTOP_CONFIG") {
        return Some(PathBuf::from(path));
    }
    let home = PathBuf::from(std::env::var_os("HOME")?);
    if cfg!(target_os = "macos") {
        Some(home.join("Library/Application Support/Arca Desktop/config.json"))
    } else {
        Some(home.join(".config/arca-desktop/config.json"))
    }
}

pub fn parse(text: &str) -> Result<Config, String> {
    let config: Config =
        serde_json::from_str(text).map_err(|e| format!("the config is not valid: {e}"))?;
    for node in &config.nodes {
        if node.command.is_empty() {
            return Err(format!("node {}: the command is empty", node.label));
        }
    }
    if config
        .shortcut
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        return Err("the shortcut is empty: leave it null to have none".into());
    }
    Ok(config)
}

/// The config at `path`; a file that is not there is the empty config.
pub fn load(path: &Path) -> Result<Config, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// What reading the sources gave: the apps, and a sentence for each source that failed. A node that does not answer
/// costs its own apps only.
#[derive(Debug, Default)]
pub struct Loaded {
    pub apps: Vec<App>,
    pub problems: Vec<String>,
}

pub fn load_apps(config: &Config) -> Loaded {
    load_apps_with(config, &|argv| run(argv, Duration::from_secs(20)))
}

/// The same, with the way a command is run given, for tests.
pub fn load_apps_with(config: &Config, run: &dyn Fn(&[String]) -> Result<Value, String>) -> Loaded {
    let mut problems = Vec::new();
    let mut sources = Vec::new();
    let mut configured = Vec::new();
    for app in &config.apps {
        match app.to_app() {
            Ok(app) => configured.push(app),
            Err(CatalogError(e)) => problems.push(e),
        }
    }
    sources.push(configured);
    for node in &config.nodes {
        let answer = |verb: &str| {
            let mut argv = node.command.clone();
            argv.push(verb.to_string());
            run(&argv).map_err(|e| format!("{}: {verb}: {e}", node.label))
        };
        let services = match answer("service_list") {
            Ok(v) => v,
            Err(e) => {
                problems.push(e);
                continue;
            }
        };
        // A node with no edge has no routes; its services are still listed.
        let routes = answer("route_list").unwrap_or_else(|e| {
            problems.push(e);
            Value::Null
        });
        match catalog::from_node(&node.view(), &services, &routes) {
            Ok(apps) => sources.push(apps),
            Err(CatalogError(e)) => problems.push(e),
        }
    }
    Loaded {
        apps: catalog::merge(sources),
        problems,
    }
}

/// Runs a command and reads what it printed as JSON. The command is killed after `limit`, and its output is waited for no
/// longer than that either: a process it left behind holding a pipe open (an ssh control master) never stalls the load.
pub fn run(argv: &[String], limit: Duration) -> Result<Value, String> {
    use std::io::Read;
    use std::sync::mpsc;

    let (program, args) = argv.split_first().ok_or("empty command")?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    // Both pipes are read while the command runs, so a long answer never stalls it. Each reader sends what it read
    // when its pipe closes; a reader whose pipe stays open is left behind and ends when the pipe does.
    let drain = |mut pipe: Box<dyn Read + Send>| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            let _ = tx.send(bytes);
        });
        rx
    };
    let stdout = drain(Box::new(child.stdout.take().ok_or("no stdout")?));
    let stderr = drain(Box::new(child.stderr.take().ok_or("no stderr")?));
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if started.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("no answer in {} seconds", limit.as_secs()));
            }
            None => std::thread::park_timeout(Duration::from_millis(50)),
        }
    };
    let left = || {
        limit
            .saturating_sub(started.elapsed())
            .max(Duration::from_millis(200))
    };
    let out = stdout
        .recv_timeout(left())
        .map_err(|_| "its output stayed open after it exited".to_string())?;
    // Standard error is only for the sentence on failure: an ssh master holding it open costs nothing.
    let err = stderr
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default();
    if !status.success() {
        let err = String::from_utf8_lossy(&err);
        let line = err
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(200)
            .collect::<String>();
        return Err(format!("exited with {status}: {line}"));
    }
    serde_json::from_slice(&out).map_err(|_| "it did not print JSON".to_string())
}
