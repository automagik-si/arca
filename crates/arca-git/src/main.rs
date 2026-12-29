//! `arca-git`: the commands of `arca git` as a program of its own. See `docs/GIT.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    match arca_git::cli::run("arca-git", std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arca-git: {e}");
            ExitCode::FAILURE
        }
    }
}
