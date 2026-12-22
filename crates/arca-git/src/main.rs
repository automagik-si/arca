//! `arca-git`: see `docs/GIT.md`.

use arca_git::land::Lander;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
usage: arca-git [--root <dir>] <command>
  init <repo> --from <path or URL> [--branch dev]   import a repository
  token <repo> --out <file>                         make the token that may submit changes, replacing the one before
  serve [--listen 127.0.0.1:7790]                   accept changes (alex-serve land)
  approve <repo> <id>                               let a change to protected paths land; needs a terminal
  verify <repo> [--json]                            check every landing's receipt and list them
The root is $ARCA_GIT_ROOT, or ~/.local/state/arca-git.";

type Run = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arca-git: {e}");
            ExitCode::FAILURE
        }
    }
}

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

fn run(mut args: Vec<String>) -> Run {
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
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init", repo] => {
            let from = from.ok_or("init needs --from")?;
            let config = lander.init(repo, &from, branch.as_deref().unwrap_or("dev"))?;
            println!("{} at {}", lander.repo_dir(repo).display(), config.imported);
        }
        ["token", repo] => {
            let out = out.ok_or("token needs --out")?;
            arca_git::config::write_private(
                &std::path::absolute(Path::new(&out))?,
                lander.new_token(repo)?.as_bytes(),
            )?;
        }
        ["serve"] => serve(lander, listen.as_deref().unwrap_or("127.0.0.1:7790"))?,
        ["approve", repo, id] => approve(&lander, repo, id)?,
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
        _ => return Err(USAGE.into()),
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
fn approve(lander: &Lander, repo: &str, id: &str) -> Run {
    let (request, diff) = lander.request(repo, id)?;
    if !std::io::stdin().is_terminal() {
        return Err("approving needs a person at a terminal".into());
    }
    println!("{}", visible(&String::from_utf8_lossy(&diff)));
    println!(
        "\n{}\nchanges what decides about later changes: {}",
        visible(&request.subject),
        visible(&request.protected.join(", "))
    );
    print!("Type `approve` to let exactly this patch land: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if line.trim() != "approve" {
        return Err("not approved".into());
    }
    lander.approve(repo, id)?;
    println!(
        "Approved. Submit the change again with the change id {}.",
        request.change_id
    );
    Ok(())
}

fn serve(lander: Lander, listen: &str) -> Run {
    let addr: std::net::SocketAddr = listen.parse()?;
    if !addr.ip().is_loopback() {
        return Err("only a loopback address: there is no TLS yet".into());
    }
    tokio::runtime::Runtime::new()?.block_on(async {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        println!("listening on http://{}", listener.local_addr()?);
        // A landing in progress is finished before the process ends.
        let stop = async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
            }
        };
        axum::serve(listener, arca_git::serve::router(Arc::new(lander))).with_graceful_shutdown(stop).await
    })?;
    Ok(())
}
