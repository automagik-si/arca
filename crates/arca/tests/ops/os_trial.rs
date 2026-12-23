//! `arca serve` on an Arca OS 2 version on trial: it holds back what the version before may not read, and does it by itself
//! once the version is confirmed. A script stands in for the OS's root step.

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::common::*;

struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private(path: &Path, content: Option<&str>) {
    match content {
        None => fs::create_dir(path).unwrap(),
        Some(text) => fs::write(path, text).unwrap(),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn serve_does_what_waited_after_the_confirmation_without_a_restart() {
    let scratch = Scratch::new("os-trial");
    let fake = start_fake(&scratch);
    let state = scratch.path("state");
    private(&state, None);
    private(&scratch.path("tokens"), None);
    let helper = scratch.path("os-update");
    private(&helper, Some("#!/bin/sh\ncat \"${0%/*}/status\"\n"));
    let status = |trying: bool| {
        let answer = json!({
            "schema": 1, "version": "202611080000", "origin": "arca-os2/tpm2/required", "keys": [], "trying": trying,
        });
        // Whole at once: the server reads it at any time.
        fs::write(scratch.path("next"), answer.to_string()).unwrap();
        fs::rename(scratch.path("next"), scratch.path("status")).unwrap();
    };
    status(true);
    let config = scratch.path("node.json");
    fs::write(
        &config,
        json!({
            "stateDir": state,
            "incus": { "socket": fake.socket(), "pools": [] },
            "listen": { "unix": scratch.path("arca.sock") },
            "tokens": { "hashDir": scratch.path("tokens") },
            "kernel": { "projects": ["arcak-scratch-trial"], "scratch": true, "droiddProjects": ["droid"] },
        })
        .to_string(),
    )
    .unwrap();
    let mut serve = Serve(
        Command::new(env!("CARGO_BIN_EXE_arca"))
            .args(["serve", "--config"])
            .arg(&config)
            .env("ARCA_TEST_OS_UPDATE", &helper)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let log = BufReader::new(serve.0.stderr.take().unwrap());
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        log.lines()
            .map_while(Result::ok)
            .try_for_each(|line| send.send(line))
    });
    let mut seen = Vec::new();
    let mut until = |words: &str| {
        while !seen.iter().any(|line: &String| line.contains(words)) {
            match lines.recv_timeout(Duration::from_secs(60)) {
                Ok(line) => seen.push(line),
                Err(_) => panic!("the server says {words:?}: {seen:#?}"),
            }
        }
        seen.join("\n")
    };

    until("this OS version is on trial");
    let deadline = Instant::now() + Duration::from_secs(60);
    while UnixStream::connect(scratch.path("arca.sock")).is_err() {
        assert!(Instant::now() < deadline, "the server listens");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!state.join("templates").exists());

    status(false);
    let log = until("the store is in the form of this version");
    assert!(log.contains("this OS version is confirmed"), "{log}");
    let made = state.join("templates/.offered-by-arca");
    let deadline = Instant::now() + Duration::from_secs(60);
    while fs::read_to_string(&made).unwrap_or_default().is_empty() {
        assert!(Instant::now() < deadline, "the templates come");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(serve.0.try_wait().unwrap().is_none(), "it still runs");
}
