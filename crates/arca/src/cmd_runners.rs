//! `runners status | drain [--wait] | resume`: how many job machines this host's runner pools hold, and the drain mark,
//! the file that says this host takes no new CI jobs. No network call and no token: it reads and writes only under
//! `<stateDir>/runners`, and it never stops or signals a machine or a process. Only the Firecracker launcher keeps a
//! record of each machine, so a machine of the Incus launcher is not counted.

use std::io;
use std::thread;
use std::time::{Duration, Instant};

use arca_runners::record::{draining, machines_left, set_drain};
use serde_json::{Value, json};

use crate::{Does, Failure, Flags, Origin, load_config_to, parse_flags, unknown_word, usage_of};

/// How often `drain --wait` counts the machines.
const LOOK: Duration = Duration::from_secs(2);
/// How long the count stays zero before the wait ends.
const SETTLE: Duration = Duration::from_secs(10);

/// What one action does with the mark.
#[derive(Clone, Copy)]
enum Action {
    Status,
    Drain,
    Resume,
}

pub fn command(rest: &[String]) -> Result<Option<Value>, Failure> {
    let (action, rest) = match rest.split_first() {
        Some((word, rest)) if word == "status" => (Action::Status, rest),
        Some((word, rest)) if word == "drain" => (Action::Drain, rest),
        Some((word, rest)) if word == "resume" => (Action::Resume, rest),
        other => return Err(unknown_action(other.map(|(word, _)| word.as_str()))),
    };
    match action {
        Action::Status => run(action, &parse_flags(rest, &["config"], &[])?),
        Action::Drain => run(action, &parse_flags(rest, &["config"], &["wait"])?),
        Action::Resume => run(action, &parse_flags(rest, &["config"], &[])?),
    }
}

/// The refusal of an action that is missing or not known, with the usage lines under it.
fn unknown_action(given: Option<&str>) -> Failure {
    let refused = unknown_word("a runners action", given, &["status", "drain", "resume"]);
    let lines: Vec<String> = usage_of("runners", None)
        .iter()
        .map(|line| format!("  arca {}", line.trim_start()))
        .collect();
    Failure::Usage(format!(
        "{}\nusage:\n{}",
        refused.message(),
        lines.join("\n")
    ))
}

fn run(action: Action, flags: &Flags) -> Result<Option<Value>, Failure> {
    let (word, does) = match action {
        Action::Status => ("status", Does::Reads),
        Action::Drain => ("drain", Does::Acts),
        Action::Resume => ("resume", Does::Acts),
    };
    let (chosen, cfg) = load_config_to(flags, does)?;
    if cfg.runners.is_none() {
        return Err(Failure::Config("this node has no runner pools".to_string()));
    }
    let folder = cfg.state_dir.join("runners");
    let failed = |error: io::Error| {
        Failure::Runtime(match error.kind() {
            io::ErrorKind::PermissionDenied => format!(
                "the runner pools' folder {} cannot be used: permission denied. Run this as the daemon's user (sudo arca runners {word} --config {})",
                folder.display(),
                chosen.path.display()
            ),
            _ => format!(
                "the runner pools' folder {} cannot be used: {error}",
                folder.display()
            ),
        })
    };
    match action {
        Action::Status => {}
        Action::Drain => set_drain(&folder, true).map_err(failed)?,
        Action::Resume => set_drain(&folder, false).map_err(failed)?,
    }
    if flags.switch("wait") {
        let config = match chosen.origin {
            Origin::Flag => format!(" --config {}", chosen.path.display()),
            Origin::Variable | Origin::Default => String::new(),
        };
        eprintln!(
            "arca: this host is marked to take no new CI jobs; waiting until no job machine is left. Ctrl-C ends the wait and leaves the mark: arca runners resume{config} undoes it"
        );
        wait_empty(
            || Ok(machines_left(&folder)?.values().sum()),
            LOOK,
            SETTLE,
            |left| eprintln!("arca: job machines left: {left}"),
        )
        .map_err(failed)?;
    }
    let machines = machines_left(&folder).map_err(failed)?;
    Ok(Some(json!({
        "draining": draining(&folder).map_err(failed)?,
        "left": machines.values().sum::<usize>(),
        "machines": machines,
    })))
}

/// Waits until `count` has said zero twice, at least `settle` apart, and nothing else in between: a job that GitHub
/// handed over just before the mark may not have its machine yet. It counts every `look`, and tells `say` each count
/// that differs from the one before.
fn wait_empty(
    mut count: impl FnMut() -> io::Result<usize>,
    look: Duration,
    settle: Duration,
    mut say: impl FnMut(usize),
) -> io::Result<()> {
    let mut said = None;
    let mut empty_since: Option<Instant> = None;
    loop {
        let left = count()?;
        if said != Some(left) {
            say(left);
            said = Some(left);
        }
        if left > 0 {
            empty_since = None;
        } else if empty_since.get_or_insert_with(Instant::now).elapsed() >= settle {
            return Ok(());
        }
        thread::sleep(look);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_ends_after_two_zero_counts_with_a_pause() {
        let settle = Duration::from_millis(20);
        let mut counts = [2, 1, 0, 1].into_iter();
        let mut looked = Vec::new();
        let mut said = Vec::new();
        wait_empty(
            || {
                looked.push(Instant::now());
                Ok(counts.next().unwrap_or(0))
            },
            Duration::from_millis(1),
            settle,
            |left| said.push(left),
        )
        .expect("the counts can be read");
        // The first zero did not end it: a machine came after it, and the pause began again.
        assert_eq!(said, [2, 1, 0, 1, 0]);
        // The fifth look is the first zero of the last run of zeros.
        let last = *looked.last().expect("it looked");
        assert!(looked.len() > 5, "{} looks", looked.len());
        assert!(last - looked[4] >= settle, "{:?}", last - looked[4]);
    }
}
