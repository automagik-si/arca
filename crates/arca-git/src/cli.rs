//! The commands: `arca git`, and the same as a program of its own, `arca-git`. See `docs/GIT.md`.

use crate::config::{Base, RepoConfig};
use crate::land::{Lander, Update};
use crate::wire::Outcome;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const USAGE: &str = "[--root <dir>] <command>
  init <repo> --from <path or URL> [--branch dev]   import a repository
       [--follow]                                   and get its updates from now on
  token <repo> --out <file>                         make the token that may submit changes, replacing the one before
  serve [--listen 127.0.0.1:7790]                   accept changes (alex-serve land)
  update <repo>                                     get what is new in the base, test it, and offer it
  waiting <repo>                                    list the changes that wait for a person
  approve <repo> <id>                               let a waiting change land; needs a terminal
  refuse <repo> <id>                                do not let it land, and do not offer it again
  verify <repo> [--json]                            check every landing's receipt and list them
The root is $ARCA_GIT_ROOT, or ~/.local/state/arca-git.";

pub type Run = Result<(), Box<dyn std::error::Error>>;

/// The command line is wrong.
#[derive(Debug)]
pub struct Usage(String);

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Usage {}

/// Takes `--name value` out of `args`.
fn option(args: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    let Some(at) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(format!("{name} needs a value"));
    }
    args.remove(at);
    Ok(Some(args.remove(at)))
}

/// Whether these arguments start the server. An option can stand before the command.
pub fn serves(args: &[String]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" | "--from" | "--branch" | "--out" | "--listen" => _ = args.next(),
            "--json" | "--follow" => {}
            command => return command == "serve",
        }
    }
    false
}

/// Runs one command. `program` is how the caller is called, for the commands it names.
pub fn run(program: &str, mut args: Vec<String>) -> Run {
    let root = match option(&mut args, "--root")?.or_else(|| std::env::var("ARCA_GIT_ROOT").ok()) {
        Some(root) => PathBuf::from(root),
        None => PathBuf::from(std::env::var("HOME")?).join(".local/state/arca-git"),
    };
    let lander = Lander::new(std::path::absolute(root)?);
    let (from, branch) = (option(&mut args, "--from")?, option(&mut args, "--branch")?);
    let (out, listen) = (option(&mut args, "--out")?, option(&mut args, "--listen")?);
    let json = args
        .iter()
        .position(|a| a == "--json")
        .map(|at| args.remove(at))
        .is_some();
    let follow = args
        .iter()
        .position(|a| a == "--follow")
        .map(|at| args.remove(at))
        .is_some();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init", repo] => {
            let from = from.ok_or("init needs --from")?;
            let config = lander.init(repo, &from, branch.as_deref().unwrap_or("dev"))?;
            if follow {
                let base = Base {
                    url: from,
                    branch: config.branch.clone(),
                };
                let imported = config.imported.clone();
                lander.save_config(
                    repo,
                    &RepoConfig {
                        base: Some(base),
                        ..config
                    },
                )?;
                println!(
                    "{} at {imported}, with updates",
                    lander.repo_dir(repo).display()
                );
            } else {
                println!("{} at {}", lander.repo_dir(repo).display(), config.imported);
            }
        }
        ["token", repo] => {
            let out = out.ok_or("token needs --out")?;
            crate::config::write_private(
                &std::path::absolute(Path::new(&out))?,
                lander.new_token(repo)?.as_bytes(),
            )?;
        }
        ["serve"] => serve(
            program,
            lander,
            listen.as_deref().unwrap_or("127.0.0.1:7790"),
        )?,
        ["update", repo] => report(program, &lander, repo, &lander.update(repo)?)?,
        ["waiting", repo] => {
            for request in lander.waiting(repo)? {
                println!("{}\n{}\n", request.patch_sha256, visible(&request.subject));
            }
        }
        ["refuse", repo, id] => lander.refuse(repo, id)?,
        ["approve", repo, id] => approve(program, &lander, repo, id)?,
        ["verify", repo] => {
            let landings = lander.verify(repo)?;
            if json {
                println!("{}", serde_json::to_string(&landings)?);
            } else {
                for l in &landings {
                    println!(
                        "{} {} {}",
                        &l.commit[..12],
                        &l.receipt_sha256[..12],
                        visible(&l.subject)
                    );
                }
                println!("{} landing(s), every receipt is valid", landings.len());
                let done = lander.problems(repo)?;
                if let Some(newest) = landings.first()
                    && done
                        .as_ref()
                        .is_none_or(|(commit, _)| *commit != newest.commit)
                {
                    println!("the newest landing is not copied yet");
                }
                for problem in done.iter().flat_map(|(_, problems)| problems) {
                    println!("problem: {}", visible(problem));
                }
            }
        }
        _ => return Err(Usage(format!("usage: {program} {USAGE}")).into()),
    }
    Ok(())
}

/// Text from a change, without the characters that could hide a part of it on a terminal.
fn visible(text: &str) -> String {
    let hides = |c: char| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    text.chars()
        .map(|c| if hides(c) { '\u{fffd}' } else { c })
        .collect()
}

/// Shows the change and asks. The typed word guards against a script, not against a hostile program of the same user.
fn approve(program: &str, lander: &Lander, repo: &str, id: &str) -> Run {
    let (request, diff) = lander.request(repo, id)?;
    if !std::io::stdin().is_terminal() {
        return Err("approving needs a person at a terminal".into());
    }
    println!("{}", visible(&String::from_utf8_lossy(&diff)));
    println!("\n{}", visible(&request.subject));
    if !request.protected.is_empty() {
        println!(
            "changes what decides about later changes: {}",
            visible(&request.protected.join(", "))
        );
    }
    print!("Type `approve` to let exactly this patch land: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if line.trim() != "approve" {
        return Err("not approved".into());
    }
    lander.approve(repo, id)?;
    if let Some(commit) = &request.offers {
        return report(program, lander, repo, &lander.offer(repo, commit)?);
    }
    println!(
        "Approved. Submit the change again with the change id {}.",
        request.change_id
    );
    Ok(())
}

/// Says what became of an update, and copies it if it landed.
fn report(program: &str, lander: &Lander, repo: &str, update: &Update) -> Run {
    match update {
        Update::Nothing => println!("{repo} already has everything the base has"),
        Update::Refused => {
            println!("{repo}: the base has nothing newer than the update you refused")
        }
        Update::Offered(Outcome::Landed { commit_sha, .. }) => {
            println!("{repo}: the update landed as {commit_sha}");
            for problem in lander.follow_up(repo)? {
                println!("problem: {}", visible(&problem));
            }
        }
        Update::Offered(Outcome::PendingApproval { approval_id }) => println!(
            "{repo}: an update passed your checks and waits for you\n  {program} approve {repo} {approval_id}\n  {program} refuse {repo} {approval_id}"
        ),
        Update::Offered(Outcome::GateFailed { checks, summary }) => {
            println!(
                "{repo}: the update does not work here: {}",
                visible(summary)
            );
            for check in checks.iter().filter(|c| !c.passed) {
                println!(
                    "  {}: {}",
                    check.name,
                    visible(check.summary.as_deref().unwrap_or(""))
                );
            }
            println!("{BY_HAND}");
        }
        Update::Offered(Outcome::Conflict { conflicts, .. }) => {
            println!("{repo}: the update and your own changes touch the same lines:");
            for conflict in conflicts {
                println!("  {}", visible(&conflict.path));
            }
            println!("{BY_HAND}");
        }
    }
    Ok(())
}

const BY_HAND: &str = "Nothing changed. To take it anyway, in a clone: fetch and merge refs/base/branch from the Lander's repository, fix it, commit, and land that.";

/// Once a day, looks for updates of every repository that has a base.
fn look_for_updates(program: &str, lander: &Lander) {
    loop {
        for repo in lander.following() {
            let done = lander.update(&repo).map_err(Into::into);
            if let Err(e) = done.and_then(|update| report(program, lander, &repo, &update)) {
                eprintln!("{repo}: no update: {e}");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(24 * 60 * 60));
    }
}

fn serve(program: &str, lander: Lander, listen: &str) -> Run {
    let addr: std::net::SocketAddr = listen.parse()?;
    if !addr.ip().is_loopback() {
        return Err("only a loopback address: there is no TLS yet".into());
    }
    tokio::runtime::Runtime::new()?.block_on(async {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        println!("listening on http://{}", listener.local_addr()?);
        let lander = Arc::new(lander);
        let updates = lander.clone();
        let program = program.to_owned();
        std::thread::spawn(move || look_for_updates(&program, &updates));
        // A landing in progress is finished before the process ends.
        let stop = async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
            }
        };
        axum::serve(listener, crate::serve::router(lander)).with_graceful_shutdown(stop).await
    })?;
    Ok(())
}
