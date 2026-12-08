//! The Automagik workspace's keeper and first boot (`templates/automagik-workspace.sh`) against a fake `docker`.
//!
//! The script is the shipped one, unchanged: only what it reaches outside itself is replaced. `docker`, `systemctl`
//! and `apt-get` are scripts on its `PATH` (`tests/automagik_workspace/fake-docker.sh` keeps each container as a
//! directory, refuses a container that joins the network namespace of one that is not running, and plays the image's
//! health check with a code the test sets). The `PATH` holds the programs the script lists for itself and nothing
//! else, so a program it uses and does not list fails these tests. Paths and pauses come from the environment.
//!
//! So this proves the script's own logic: what each of the three containers is started with, for both reaches (a
//! Cloudflare Tunnel connector or a tailnet node), that the gate and that part join the server's namespace and
//! follow it, that the tunnel waits for its token and is the only part a new
//! token replaces, the health words, the refusals, and that the token reaches no output, no file outside the
//! machine's memory and no command line. It does not prove Docker, the two images, the gate, cloud-init or
//! Cloudflare; `docs/OPERATING.md` lists what stays unproven.
//!
//! The tests need `bash`, `jq` and the usual core utilities on the machine that runs them. The token is made here.

use crate::common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const SERVER_IMAGE: &str = "registry.example/server@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const LANE_IMAGE: &str = "ghcr.io/automagik-si/automagik-server";
const INSTALL_VERSION: &str = "3.160.2";
const INSTALL_DIGEST: &str =
    "sha256:1b8fd1667accfc8d3e08b9646cc0b9a97d83b4021ecea40bde1c2787694ec2d7";
const NEXT_VERSION: &str = "3.161.0";
const NEXT_DIGEST: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const PNPM: &str = "/usr/local/bin/pnpm";
const TOKEN: &str = "eyJzeW50aGV0aWMiOiJ0dW5uZWwtdG9rZW4tZm9yLXRlc3RzLW9ubHkifQ";
const OTHER_TOKEN: &str = "eyJzeW50aGV0aWMiOiJhLXNlY29uZC10dW5uZWwtdG9rZW4ifQ";
const URL: &str = "https://team.example.org";
const ACCESS_TEAM: &str = "example.cloudflareaccess.com";
const ACCESS_AUDIENCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TAILNET_URL: &str = "https://workspace1.tail0example.ts.net";
const AUTHKEY: &str = "synthetic-tailnet-auth-key-for-these-tests-only-0123456789";
const OTHER_AUTHKEY: &str = "another-synthetic-tailnet-auth-key-for-these-tests-9876543210";
const CLAIM_CODE: &str = "5ynthet1cc1a1mc0de5ynthet1cc1a1m";
static SEQ: AtomicU64 = AtomicU64::new(0);

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/automagik-workspace.sh")
}

fn which(tool: &str) -> PathBuf {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .output()
        .expect("sh");
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(
        output.status.success() && path.starts_with('/'),
        "this test needs bash, jq and the core utilities on this machine; {tool} is missing"
    );
    PathBuf::from(path)
}

fn executable(path: &Path, text: &str) {
    fs::write(path, text).expect("a script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("0755");
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// This user and group, as `uid:gid`: the scratch machine's files are this user's, where the real one's are the
/// server's and the tunnel's.
fn me() -> String {
    let id = |flag: &str| {
        let output = Command::new(which("id")).arg(flag).output().expect("id");
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    format!("{}:{}", id("-u"), id("-g"))
}

/// The programs the script says it starts: the words of its `WS_PROGRAMS`.
fn listed_programs() -> Vec<String> {
    let text = fs::read_to_string(script()).expect("the script");
    let list = text
        .split_once("WS_PROGRAMS='")
        .and_then(|(_, rest)| rest.split_once('\''))
        .expect("the script lists its programs")
        .0;
    list.split_whitespace().map(str::to_string).collect()
}

/// The connector's image, which the script fixes: the value of its `TUNNEL_IMAGE`.
fn tunnel_image() -> String {
    let text = fs::read_to_string(script()).expect("the script");
    text.lines()
        .find_map(|line| line.strip_prefix("TUNNEL_IMAGE="))
        .expect("the script pins the connector")
        .to_string()
}

/// The tailnet node's image, which the script fixes: the value of its `TAILNET_IMAGE`.
fn tailnet_image() -> String {
    let text = fs::read_to_string(script()).expect("the script");
    text.lines()
        .find_map(|line| line.strip_prefix("TAILNET_IMAGE="))
        .expect("the script pins the tailnet node")
        .to_string()
}

/// The stand-in for cosign: it writes its call into docker's call log, so that the order of the check and the pull
/// shows, and the home it was given beside it. While `docker/cosign-fail` is there it says that file's words on its
/// standard error and fails, as cosign does for an image without a matching attestation.
fn fake_cosign() -> String {
    format!(
        "#!{}\nprintf 'cosign %s\\n' \"$*\" >>\"$FAKE_DOCKER_DIR/calls.log\"\nprintf '%s\\n' \"$HOME\" >\"$FAKE_DOCKER_DIR/cosign-home\"\nimage=${{*: -1}}\nhang=\"$FAKE_DOCKER_DIR/cosign-hang-${{image##*@}}\"\nif [ -p \"$hang\" ]; then\n  : >\"$hang.started\"\n  read -r <\"$hang\"\nfi\nfor fail in \"$FAKE_DOCKER_DIR/cosign-fail\" \"$FAKE_DOCKER_DIR/cosign-fail-${{image##*@}}\"; do\n  if [ -e \"$fail\" ]; then\n    cat \"$fail\" >&2\n    exit 1\n  fi\ndone\necho '{{\"payloadType\":\"application/vnd.in-toto+json\"}}'\n",
        which("bash").display()
    )
}

/// The name Sigstore's release gives this machine's architecture, as the first boot picks it.
fn cosign_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

/// The cosign arguments the keeper must give: SLSA v1 provenance, a certificate GitHub Actions issued to a workflow
/// of Automagik's repository, and the image by digest.
fn cosign_call(image: &str) -> String {
    format!(
        "cosign verify-attestation --type slsaprovenance1 --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp ^https://github\\.com/automagik-si/automagik/ --certificate-github-workflow-repository automagik-si/automagik {image}"
    )
}

/// A workspace reached on a tailnet, under the machine's own tailnet name.
fn tailnet_settings() -> Value {
    json!({ "reach": "tailnet", "publicUrl": TAILNET_URL, "serverImage": SERVER_IMAGE, "automagikPnpm": PNPM, "repoUrl": "https://github.com/example/project", "repoRef": "" })
}

/// What `tailscale status --json` says, as far as the keeper reads it.
fn tailnet_status(workspace: &Workspace, backend: &str, name: &str) {
    let fresh = workspace.dir.join("docker/tailnet-status.json.new");
    fs::write(
        &fresh,
        json!({ "BackendState": backend, "Self": { "DNSName": name } }).to_string(),
    )
    .expect("the status");
    fs::rename(fresh, workspace.dir.join("docker/tailnet-status.json")).expect("the status");
}

/// A workspace's settings with a public address and no Cloudflare Access application.
fn settings(public_url: &str) -> Value {
    json!({ "publicUrl": public_url, "serverImage": SERVER_IMAGE, "automagikPnpm": PNPM, "repoUrl": "https://github.com/example/project", "repoRef": "" })
}

/// The server's explicit image-user environment, with all homes on its one /data mount.
fn server_environment() -> String {
    format!(
        "--user {} -e HOME=/data -e AUTOMAGIK_HOME=/data -e AUTOMAGIK_BOTS_HOME=/data/bots -e DSH_HOME=/data/dsh -e HERDR_APP_HOME=/data/herdr-app -e AUTOMAGIK_WORKSPACE=/data/workspace -e HC_TERMINAL_SOCKET=/data/run/herdr-core/default.sock -e AUTOMAGIK_PNPM={PNPM}",
        me()
    )
}

/// The same, with the owner's Cloudflare Access application for that address.
fn settings_with_access(public_url: &str) -> Value {
    let mut value = settings(public_url);
    value["accessTeamDomain"] = json!(ACCESS_TEAM);
    value["accessAudience"] = json!(ACCESS_AUDIENCE);
    value["accessEmails"] = json!(["owner@example.com", "second.owner+ws@example.org"]);
    value
}

struct Workspace {
    dir: PathBuf,
    child: Option<Child>,
    /// Seconds between two looks of the keeper, as the script's `WS_TICK` takes them.
    tick: &'static str,
}

impl Workspace {
    /// A scratch machine: the settings as cloud-init would have written them, an empty secrets directory, and a
    /// `PATH` of the stand-ins and the script's listed programs only. Nothing runs yet.
    fn new(settings: &Value) -> Workspace {
        let dir = std::env::temp_dir().join(format!(
            "arca-automagik-workspace-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        for sub in ["bin", "secrets", "docker", "etc"] {
            fs::create_dir_all(dir.join(sub)).expect("scratch");
        }
        let mut settings = settings.clone();
        if settings.get("repoUrl").is_none() {
            settings["repoUrl"] = json!("https://github.com/example/project");
        }
        fs::write(dir.join("etc/settings.json"), settings.to_string()).expect("settings");
        let workspace = Workspace {
            dir,
            child: None,
            tick: "0.1",
        };
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/automagik_workspace/fake-docker.sh"),
            workspace.dir.join("bin/docker"),
        )
        .expect("the fake docker");
        fs::set_permissions(
            workspace.dir.join("bin/docker"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("0755");
        for (tool, code) in [("systemctl", 0), ("apt-get", 0)] {
            workspace.stand_in(tool, code);
        }
        // The verifier as the first boot leaves it, and Sigstore's release as the stand-in curl serves it: the same
        // stand-in, whose sha256 the test gives the script in place of the real binary's.
        fs::create_dir_all(workspace.dir.join("verifier")).expect("scratch");
        executable(&workspace.dir.join("verifier/cosign"), &fake_cosign());
        fs::write(workspace.dir.join("cosign-release"), fake_cosign()).expect("the release");
        executable(
            &workspace.dir.join("bin/curl"),
            &format!(
                "#!{bash}\ncase \"$*\" in *api.github.com/repos/*) [ ! -e '{api_fail}' ] || exit 22; cat '{api}'; exit ;; esac\nprintf '%s\\n' \"$*\" >>'{log}'\n[ ! -e '{fail}' ] || exit 22\nwhile [ $# -gt 0 ]; do\n  case $1 in\n    -o) out=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ncat '{release}' >\"$out\"\n",
                api_fail = workspace.dir.join("api-fail").display(),
                api = workspace.dir.join("api.json").display(),
                bash = which("bash").display(),
                log = workspace.dir.join("curl.log").display(),
                fail = workspace.dir.join("curl-fail").display(),
                release = workspace.dir.join("cosign-release").display(),
            ),
        );
        fs::write(workspace.dir.join("api.json"), r#"{"id":42}"#).expect("API");
        for program in listed_programs() {
            let link = workspace.dir.join("bin").join(&program);
            if !link.exists() {
                std::os::unix::fs::symlink(which(&program), link).expect("a link");
            }
        }
        // Real Git, with HTTPS transport redirected only in this test process to a local repository.
        let source = workspace.dir.join("source");
        fs::create_dir(&source).expect("source");
        git_at(&source, &["init", "-b", "main"]);
        git_at(&source, &["config", "user.name", "Fixture"]);
        git_at(&source, &["config", "user.email", "fixture@example.org"]);
        fs::write(source.join("README"), "project\n").expect("source file");
        git_at(&source, &["add", "."]);
        git_at(&source, &["commit", "-m", "fixture"]);
        fs::write(
            workspace.dir.join("git-global"),
            format!(
                "[url \"{}\"]\n    insteadOf = https://github.com/example/project\n",
                source.display()
            ),
        )
        .expect("test Git transport");
        workspace.secret_named("GITHUB_TOKEN", "synthetic-repository-credential");
        workspace.secret_named("GITHUB_BOT_ID", "42");
        workspace.secret_named(
            "GITHUB_BOT_IDENTITY",
            r#"{"id":"42","login":"arca-repositories[bot]"}"#,
        );
        // Privilege switching is the only fake: CI runs unprivileged, already as the target uid.
        // Remove the listed-program symlink before installing a stand-in.
        let _ = fs::remove_file(workspace.dir.join("bin/setpriv"));
        executable(
            &workspace.dir.join("bin/setpriv"),
            &format!(
                "#!{}\n[ \"$1 $2 $3 $4 $5 $6\" = \"--reuid {} --regid {} --clear-groups --\" ] || exit 98\nshift 6\nexec \"$@\"\n",
                which("bash").display(),
                me().split(':').next().unwrap(),
                me().split(':').nth(1).unwrap()
            ),
        );
        let _ = fs::remove_file(workspace.dir.join("bin/git"));
        executable(
            &workspace.dir.join("bin/git"),
            &format!(
                "#!{}\nprintf '%s\\n' \"$*\" >>'{}'\nexec '{}' \"$@\"\n",
                which("bash").display(),
                workspace.dir.join("git-argv.log").display(),
                which("git").display()
            ),
        );
        workspace
    }

    /// A stand-in that records its arguments in `<tool>.log` and exits with `code`.
    fn stand_in(&self, tool: &str, code: i32) {
        executable(
            &self.dir.join("bin").join(tool),
            &format!(
                "#!{}\nprintf '%s\\n' \"$*\" >>'{}'\nexit {code}\n",
                which("bash").display(),
                self.dir.join(format!("{tool}.log")).display()
            ),
        );
    }

    /// What Arca does at `instance_start`: one private file per secret.
    fn secret(&self, value: &str) {
        self.secret_named("TUNNEL_TOKEN", value);
    }

    fn secret_named(&self, name: &str, value: &str) {
        let path = self.dir.join("secrets").join(name);
        let fresh = self.dir.join("secrets").join(format!("{name}.new"));
        fs::write(&fresh, value).expect("a secret");
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o600)).expect("0600");
        fs::rename(fresh, path).expect("the secret");
    }

    fn command(&self, argument: Option<&str>) -> Command {
        let me = me();
        let mut command = Command::new(which("bash"));
        command.arg(script());
        if let Some(argument) = argument {
            command.arg(argument);
        }
        command
            .env_clear()
            .env("PATH", self.dir.join("bin"))
            .env("GIT_CONFIG_GLOBAL", self.dir.join("git-global"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("WS_NAME", "team1")
            .env("WS_SETTINGS", self.dir.join("etc/settings.json"))
            .env("WS_SECRETS", self.dir.join("secrets"))
            .env("WS_DATA", self.dir.join("data"))
            .env("WS_GATE_DATA", self.dir.join("gate"))
            .env("WS_RUN", self.dir.join("run"))
            .env("WS_FOLLOW_EVERY", "1")
            .env("WS_FOLLOW_TIMEOUT", "2")
            .env("WS_FOLLOW_HEALTH", "2")
            .env("WS_CONSOLE", self.dir.join("console.log"))
            .env("WS_INSTALLED", self.dir.join("installed"))
            .env("WS_UNIT", self.dir.join("unit.service"))
            .env("WS_DOCKER_ETC", self.dir.join("docker-etc"))
            .env("WS_DATA_OWNER", &me)
            .env("WS_TUNNEL_OWNER", &me)
            .env("WS_TAILNET_OWNER", &me)
            .env("WS_TAILNET_STATE", self.dir.join("tailnet"))
            .env("WS_TICK", self.tick)
            .env("WS_STATUS_EVERY", "1")
            .env("WS_REFUSE_EVERY", "1")
            .env("WS_BACKOFF_MAX", "1")
            .env("WS_APT_PAUSE", "0")
            .env("WS_COSIGN", self.dir.join("verifier/cosign"))
            .env("WS_COSIGN_SHA256", sha256_hex(fake_cosign().as_bytes()))
            .env("WS_WORKSPACE", self.dir.join("workspace"))
            .env("WS_RUNNER_HOME", self.dir.join("runner-home"))
            .env("WS_RUNNER_PROGRAM", self.dir.join("runner-program"))
            .env("WS_RUNNER_SOCKETS", self.dir.join("runner-sockets"))
            .env("WS_RUNNER_UNIT", self.dir.join("runner.service"))
            .env("WS_RUNNER_TMPFILES", self.dir.join("runner-tmpfiles.conf"))
            .env("WS_SUDOERS", self.dir.join("sudoers.d"))
            .env("WS_PROC", self.dir.join("docker/proc"))
            .env("FAKE_CHECKOUT_MARKER", self.dir.join("checkout.json"))
            .env("FAKE_CHECKOUT_TARGET", self.dir.join("data/workspace"))
            .env("FAKE_DOCKER_DIR", self.dir.join("docker"));
        command
    }

    fn start(&mut self) {
        let out = fs::File::create(self.dir.join("out.log")).expect("the output");
        let child = self
            .command(Some("run"))
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the output"))
            .stderr(out)
            .process_group(0)
            .spawn()
            .expect("the keeper starts");
        self.child = Some(child);
    }

    /// Stops the keeper with one SIGTERM to the keeper alone, and returns its exit code. systemd signals every
    /// process of the service at once; the keeper must stop on its own signal without that help. What the keeper
    /// leaves running (a pause, a call to docker it had not finished) is ended once it is gone, as systemd ends what
    /// is left of a service, so that nothing writes into this scratch machine after the stop.
    fn stop(&mut self) -> Option<i32> {
        let mut child = self.child.take()?;
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status()
            .expect("kill");
        assert!(status.success());
        let waited = Duration::from_secs(20);
        let deadline = Instant::now() + waited;
        let code = loop {
            if let Some(status) = child.try_wait().expect("the keeper's status") {
                break status.code();
            }
            if Instant::now() >= deadline {
                // The keeper is taken back so that the drop ends it and its group.
                self.child = Some(child);
                panic!(
                    "the keeper was sent one SIGTERM and was still running {waited:?} later, under {}. It said:\n{}",
                    bash_version(),
                    self.output()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        end_group(child.id());
        code
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.dir.join(file)).unwrap_or_default()
    }

    fn output(&self) -> String {
        self.read("out.log")
    }

    /// The health code the image's own check finds in this container from now on.
    fn health(&self, name: &str, code: u16) {
        fs::write(
            self.dir.join(format!("docker/health-{name}")),
            format!("{code:03}\n"),
        )
        .expect("the health code");
    }

    /// Ends a container as if its program had exited with `code`.
    fn end(&self, name: &str, code: i32) {
        let dir = self.dir.join("docker/containers").join(name);
        fs::write(dir.join("exit"), format!("{code}\n")).expect("the exit code");
        fs::remove_file(dir.join("running")).expect("stopped");
    }

    /// Whether this container's `nth` `docker run` has finished starting it. The fake docker writes the call down
    /// first and the container's `running` file last, so a count of calls alone can be seen while the run is still
    /// under way: the container is not there to end yet, and a run that joins another one has not yet looked at it.
    fn started(&self, name: &str, nth: usize) -> bool {
        self.runs(name).len() == nth
            && self
                .dir
                .join("docker/containers")
                .join(name)
                .join("running")
                .exists()
    }

    /// The `docker run` calls that named this container, in order.
    fn runs(&self, name: &str) -> Vec<String> {
        self.read("docker/calls.log")
            .lines()
            .filter(|line| line.starts_with(&format!("run -d --name {name} ")))
            .map(str::to_string)
            .collect()
    }

    /// Everything the script wrote or ran, but for Arca's own secret files and the machine's memory (`/run`), where
    /// the token's copy lives.
    fn everything_written(&self) -> String {
        fn walk(dir: &Path, out: &mut String) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.ends_with("secrets")
                    || path.ends_with("run")
                    || path.ends_with("run-github")
                    || path.ends_with("bin")
                {
                    continue;
                }
                if path.is_dir() {
                    walk(&path, out);
                } else if let Ok(bytes) = fs::read(&path) {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                    out.push('\n');
                }
            }
        }
        let mut out = String::new();
        walk(&self.dir, &mut out);
        out
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            end_group(child.id());
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Ends every process of a process group. bash's own `kill` does it and not the `kill` program, which is not to be
/// trusted with a negative number after a signal option: `signal` in gitlab_runner_pool.rs says what procps-ng does
/// with one up to 4.0.4, and the 4.0.4 this was written beside reported success for a group that was not there.
fn end_group(group: u32) {
    let _ = Command::new(which("bash"))
        .arg("-c")
        .arg(format!("kill -KILL -- -{group}"))
        .output();
}

/// The bash that runs the keeper in these tests, as it names itself.
fn bash_version() -> String {
    let output = Command::new(which("bash"))
        .arg("--version")
        .output()
        .expect("bash");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or("a bash that does not say its version")
        .to_string()
}

fn wait_for(workspace: &Workspace, what: &str, mut ready: impl FnMut() -> bool) {
    let waited = Duration::from_secs(30);
    let deadline = Instant::now() + waited;
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "waited {waited:?} for {what}; the keeper said:\n{}\nand docker was asked:\n{}",
            workspace.output(),
            workspace.read("docker/calls.log")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn says(workspace: &Workspace, words: &str) {
    wait_for(workspace, words, || workspace.output().contains(words));
}

#[test]
fn project_homes_and_native_home_match_the_image_contract_and_persist_in_the_existing_data_mount() {
    let mut value = settings(URL);
    value["automagikPnpm"] = json!(PNPM);
    let mut workspace = Workspace::new(&value);
    workspace.start();
    says(&workspace, "the server is started from");
    let run = &workspace.runs("automagik-server")[0];
    for (name, path) in [
        ("HOME", ""),
        ("AUTOMAGIK_HOME", ""),
        ("AUTOMAGIK_BOTS_HOME", "bots"),
        ("DSH_HOME", "dsh"),
        ("HERDR_APP_HOME", "herdr-app"),
        ("AUTOMAGIK_WORKSPACE", "workspace"),
    ] {
        let container_path = if path.is_empty() {
            "/data".to_string()
        } else {
            format!("/data/{path}")
        };
        assert!(
            run.contains(&format!(" -e {name}={container_path} ")),
            "{run}"
        );
        let directory = workspace.dir.join("data").join(path);
        let metadata = fs::metadata(&directory).expect("a persistent home");
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        use std::os::unix::fs::MetadataExt;
        let data = fs::metadata(workspace.dir.join("data")).expect("data");
        assert_eq!((metadata.uid(), metadata.gid()), (data.uid(), data.gid()));
    }
    assert!(run.contains(&format!(" --user {} ", me())), "{run}");
    assert!(
        run.contains(&format!(" -e AUTOMAGIK_PNPM={PNPM} ")),
        "{run}"
    );
    assert_eq!(run.matches(" -v ").count(), 1, "one existing data mount");
    assert!(
        run.contains(" -e HC_TERMINAL_SOCKET=/data/run/herdr-core/default.sock "),
        "{run}"
    );
    assert!(
        !run.contains("--entrypoint"),
        "the image keeps its own launcher"
    );
    for path in ["secrets", "run", "run/herdr-core", "acp", "acp/clis"] {
        let directory = workspace.dir.join("data").join(path);
        let metadata = fs::metadata(&directory).expect("an image-user directory");
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        use std::os::unix::fs::MetadataExt;
        let data = fs::metadata(workspace.dir.join("data")).unwrap();
        assert_eq!((metadata.uid(), metadata.gid()), (data.uid(), data.gid()));
        assert_eq!(metadata.permissions().mode() & 0o200, 0o200);
    }
    assert!(!workspace.dir.join("data/.herdr/bots.json").exists());
    assert!(
        !workspace
            .dir
            .join("data/workspace/.herdr/bots.json")
            .exists()
    );
    let clis = workspace.dir.join("data/acp/clis");
    assert!(clis.is_dir());
    fs::write(clis.join("installed"), "persistent CLI state").expect("CLI state");
    assert_eq!(workspace.stop(), Some(0));
    workspace.end("automagik-server", 0);
    workspace.start();
    wait_for(&workspace, "a fresh server", || {
        workspace.started("automagik-server", 2)
    });
    assert_eq!(
        fs::read_to_string(clis.join("installed")).unwrap(),
        "persistent CLI state"
    );
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_cli_store_does_not_start_without_an_explicit_absolute_baked_pnpm_path() {
    for pnpm in [
        None,
        Some(json!("")),
        Some(json!(null)),
        Some(json!(10)),
        Some(json!("pnpm")),
        Some(json!("/opt/../pnpm")),
        Some(json!("/opt/pnpm\nextra")),
    ] {
        let mut value = settings(URL);
        if let Some(pnpm) = pnpm {
            value["automagikPnpm"] = pnpm;
        } else {
            value.as_object_mut().unwrap().remove("automagikPnpm");
        }
        let mut workspace = Workspace::new(&value);
        workspace.start();
        wait_for(&workspace, "a refusal or a server start", || {
            workspace.output().contains("settings.automagikPnpm")
                || !workspace.runs("automagik-server").is_empty()
        });
        assert!(
            workspace
                .output()
                .lines()
                .any(|line| line.contains("settings.automagikPnpm")
                    && line.contains("pnpm 10")
                    && line.contains("AUTOMAGIK_PNPM")),
            "{}",
            workspace.output()
        );
        assert!(workspace.read("docker/calls.log").is_empty());
        assert_eq!(workspace.stop(), Some(0));
    }
}

#[test]
fn the_shipped_template_is_a_virtual_machine_with_its_script_its_secrets_and_pins() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let template =
        arca::service::load_template(&dir, "automagik-workspace").expect("the template loads");
    assert!(template.is_vm());
    // The cloud variant of the public Debian 13 image: the one with cloud-init, which runs the first-boot script.
    assert_eq!(template.image, "images:debian/13/cloud");
    assert_eq!(template.digest, None);
    let limits = template.limits.as_ref().expect("limits");
    assert_eq!(limits.memory_hotplug, Some(false));
    assert_eq!(
        (
            limits.cpu.as_deref(),
            limits.memory.as_deref(),
            template.root_size.as_deref()
        ),
        (Some("2"), Some("4GiB"), Some("20GiB"))
    );
    // One secret for each reach: the tunnel's token, under the name the cloudflare-tunnel template uses, and the
    // tailnet node's auth key.
    assert_eq!(
        template.secrets,
        ["TUNNEL_TOKEN", "TAILSCALE_AUTHKEY", "GITHUB_TOKEN"]
    );
    let tunnel = arca::service::load_template(&dir, "cloudflare-tunnel").expect("the tunnel");
    assert_eq!(tunnel.secrets, template.secrets[..1]);
    // Nothing of it is offered to the service network or to the host: no port, no link, no host listener.
    assert!(template.ports.is_empty() && template.provides.is_none() && template.lan.is_none());
    // The first-boot script is the keeper itself, and `arca templates install` ships both files.
    let script = arca::service::first_boot(&template, &dir)
        .expect("the script")
        .expect("some");
    assert!(script.starts_with("#!/bin/bash\n"));
    for name in ["automagik-workspace.json", "automagik-workspace.sh"] {
        assert!(
            arca::cmd_templates::SHIPPED
                .iter()
                .any(|(shipped, _)| *shipped == name)
        );
    }
    // The template supplies the install digest and its version, and Arca reports the digest as its update pin.
    let settings = template.settings.as_ref().expect("settings");
    let mut keys: Vec<&str> = settings
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "accessAudience",
            "accessEmails",
            "accessTeamDomain",
            "automagikPnpm",
            "memberRunner",
            "publicUrl",
            "reach",
            "repoRef",
            "repoUrl",
            "serverImage",
            "serverVersion"
        ]
    );
    // The reach it ships with is the Cloudflare Tunnel. The tailnet node is no setting either: the script fixes it,
    // by digest, from Tailscale's own image.
    assert_eq!(settings["reach"], "cloudflare");
    let node = tailnet_image();
    let (repository, digest) = node.split_once("@sha256:").expect("a digest");
    assert_eq!(repository, "docker.io/tailscale/tailscale");
    assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(
        template
            .description
            .as_deref()
            .is_some_and(|text| text.contains("Tailscale 1.104.4"))
    );
    let image = settings["serverImage"].as_str().expect("an image");
    assert_eq!(image, format!("{LANE_IMAGE}@{INSTALL_DIGEST}"));
    assert_eq!(settings["serverVersion"], INSTALL_VERSION);
    let (repository, digest) = image.split_once("@sha256:").expect("a digest");
    assert!(repository.ends_with("/automagik-server"));
    assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
    let text = fs::read_to_string(dir.join("automagik-workspace.json")).expect("the template");
    assert_eq!(text.matches("@sha256:").count(), 1, "one value for the pin");
    assert_eq!(
        tunnel_image(),
        format!(
            "{}@{}",
            tunnel.image,
            tunnel.digest.as_deref().expect("a digest")
        )
    );
    let description = template.description.as_deref().expect("a description");
    assert!(description.contains("cloudflared 2026.10.7"));
    assert!(
        tunnel
            .description
            .as_deref()
            .is_some_and(|text| text.contains("cloudflared 2026.10.7"))
    );
    // A create gives a workspace its own reach, address and Access settings, and nothing else: the image a
    // workspace runs is the template's to pin, never a create's to choose. The address ships empty, since a default
    // that is an https address would hold every create to its host.
    assert_eq!(
        template.create_settings,
        [
            "reach",
            "publicUrl",
            "accessTeamDomain",
            "accessAudience",
            "accessEmails",
            "memberRunner",
            "automagikPnpm",
            "repoUrl",
            "repoRef"
        ]
    );
    // The member runner ships off; a create turns it on with true, and nothing else.
    assert_eq!(settings["memberRunner"], json!(false));
    let on = arca::service::create_settings(&template, Some(&json!({ "memberRunner": true })))
        .expect("a create may turn the runner on")
        .merged
        .expect("the merged settings");
    assert_eq!(on["memberRunner"], json!(true));
    assert!(
        arca::service::create_settings(&template, Some(&json!({ "memberRunner": "yes" }))).is_err()
    );
    let created = arca::service::create_settings(
        &template,
        Some(&json!({
            "reach": "tailnet",
            "publicUrl": TAILNET_URL,
            "accessEmails": "owner@example.com, second@example.org"
        })),
    )
    .expect("a create may give these")
    .merged
    .expect("the merged settings");
    assert_eq!(
        (
            &created["reach"],
            &created["publicUrl"],
            &created["accessEmails"]
        ),
        (
            &json!("tailnet"),
            &json!(TAILNET_URL),
            &json!("owner@example.com, second@example.org")
        )
    );
    assert_eq!(created["serverImage"], settings["serverImage"]);
    // The default is text, so a create that gives the list form of before is refused: only a workspace made before
    // keeps a list, which its own keeper reads.
    let refused = arca::service::create_settings(
        &template,
        Some(&json!({ "accessEmails": ["owner@example.com"] })),
    )
    .expect_err("a list is refused at create");
    assert!(
        format!("{refused:?}").contains(
            "settings.accessEmails: expected a string, the type of the template's default"
        ),
        "{refused:?}"
    );
    assert!(
        arca::service::create_settings(&template, Some(&json!({ "serverImage": SERVER_IMAGE })))
            .is_err()
    );
    // The supplied image contract pins pnpm explicitly. An empty override refuses any Docker call.
    assert_eq!(settings["automagikPnpm"], PNPM);
    let mut missing = settings.clone();
    missing["automagikPnpm"] = json!("");
    let mut unset = Workspace::new(&missing);
    unset.start();
    says(&unset, "AUTOMAGIK_PNPM is required to start the CLI store");
    assert!(unset.read("docker/calls.log").is_empty());
    assert_eq!(unset.stop(), Some(0));
    let configured =
        arca::service::create_settings(&template, Some(&json!({ "automagikPnpm": PNPM, "repoUrl": "https://github.com/example/project", "repoRef": "" })))
            .expect("the image owner's explicit pnpm path")
            .merged
            .expect("settings");
    // With pnpm supplied, the empty public address starts only the server, with its private environment.
    // Neither the address nor the Access settings goes into its environment.
    assert_eq!(settings["publicUrl"], "");
    assert_eq!(
        (
            &settings["accessTeamDomain"],
            &settings["accessAudience"],
            &settings["accessEmails"]
        ),
        (&json!(""), &json!(""), &json!(""))
    );
    let mut workspace = Workspace::new(&configured);
    workspace.start();
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); no gate is started, because no public address is set (settings.publicUrl is empty); the tunnel waits for TUNNEL_TOKEN",
    );
    assert_eq!(
        workspace.runs("automagik-server"),
        [format!(
            "run -d --name automagik-server --pull never --restart no -v {}:/data {} {}",
            workspace.dir.join("data").display(),
            server_environment(),
            settings["serverImage"].as_str().expect("an image")
        )]
    );
    assert!(workspace.runs("automagik-gate").is_empty());
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_keeper_starts_the_three_parts_in_one_namespace_and_never_shows_the_token() {
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.start();
    says(
        &workspace,
        "workspace team1: the server, the gate on loopback port 3082 and the tunnel, in one network namespace; reach cloudflare: public address https://team.example.org, sign-in by Cloudflare Access (team example.cloudflareaccess.com, 2 e-mail address(es))",
    );
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); the gate is healthy (HTTP 401 on its loopback port 3082); the tunnel waits for TUNNEL_TOKEN (service_secret_set, then instance_start); reach cloudflare: public address",
    );
    // The server: a network namespace of its own, no published port and no host network, its data on the machine's
    // disk, with private homes and pinned pnpm in its environment. It is never told its public name, so it does not
    // trust a request that comes under one: a route that names its port instead of the gate's gives nobody the workspace.
    let data = workspace.dir.join("data");
    let gate_data = workspace.dir.join("gate");
    assert_eq!(
        workspace.runs("automagik-server"),
        [format!(
            "run -d --name automagik-server --pull never --restart no -v {}:/data {} {SERVER_IMAGE}",
            data.display(),
            server_environment()
        )]
    );
    // The gate: the same image by the same digest with the gate's entrypoint, in the server's namespace, with a
    // file system it cannot write and no capability; turned on, with the exact origin, its port and the three Access
    // settings; its own data, and the server's read-only.
    assert_eq!(
        workspace.runs("automagik-gate"),
        [format!(
            "run -d --name automagik-gate --pull never --network container:automagik-server --restart no --read-only --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /nodejs/bin/node -e AUTOMAGIK_GATE_ENABLED=1 -e AUTOMAGIK_GATE_ORIGIN={URL} -e AUTOMAGIK_GATE_PORT=3082 -e AUTOMAGIK_GATE_ACCESS_TEAM_DOMAIN={ACCESS_TEAM} -e AUTOMAGIK_GATE_ACCESS_AUD={ACCESS_AUDIENCE} -e AUTOMAGIK_GATE_ACCESS_EMAILS=owner@example.com,second.owner+ws@example.org -v {}:/data -v {}:/dsh:ro {SERVER_IMAGE} /opt/automagik/gate-entrypoint.mjs",
            gate_data.display(),
            data.display()
        )]
    );
    assert!(data.is_dir() && gate_data.is_dir());
    assert!(workspace.runs("automagik-tunnel").is_empty());
    // The server's image is pulled once, after its GitHub build provenance verified, and the server and the gate
    // are started from it with --pull never, so Docker pulls it nowhere else. cosign's home is on the machine's
    // memory.
    says(
        &workspace,
        "the server image's build provenance verifies: built on GitHub by a workflow of automagik-si/automagik; pulling it",
    );
    let calls = workspace.read("docker/calls.log");
    let at = |what: &str| {
        calls
            .find(what)
            .unwrap_or_else(|| panic!("{what} is not in:\n{calls}"))
    };
    assert!(at(&format!("image inspect {SERVER_IMAGE}\n")) < at(&cosign_call(SERVER_IMAGE)));
    assert!(at(&cosign_call(SERVER_IMAGE)) < at(&format!("pull -q {SERVER_IMAGE}\n")));
    assert!(at(&format!("pull -q {SERVER_IMAGE}\n")) < at("run -d --name automagik-server "));
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("pull "))
            .count(),
        1
    );
    assert_eq!(
        workspace.read("docker/cosign-home").trim(),
        workspace.dir.join("run/cosign").display().to_string()
    );
    // Health is the image's own check, run inside each container.
    let calls = workspace.read("docker/calls.log");
    for name in ["automagik-server", "automagik-gate"] {
        assert!(calls.contains(&format!(
            "exec {name} /nodejs/bin/node /opt/automagik/healthcheck.mjs\n"
        )));
    }

    // An empty token is not a token.
    workspace.secret("\n");
    says(&workspace, "the tunnel waits: TUNNEL_TOKEN is empty");
    assert!(workspace.runs("automagik-tunnel").is_empty());

    // The token arrives, as a file with a line break at its end. The tunnel joins the server's namespace too.
    workspace.secret(&format!("{TOKEN}\n"));
    says(&workspace, "the tunnel is started from");
    let token_dir = workspace.dir.join("run/tunnel");
    assert_eq!(
        workspace.runs("automagik-tunnel"),
        [format!(
            "run -d --name automagik-tunnel --network container:automagik-server --restart no --read-only --cap-drop ALL --security-opt no-new-privileges:true --user {} -v {}:/run/arca-tunnel:ro {} tunnel --no-autoupdate --metrics 127.0.0.1:20241 run --token-file /run/arca-tunnel/token",
            me(),
            token_dir.display(),
            tunnel_image()
        )]
    );
    // The container found the token in its file, without the line break, and the file is its user's alone.
    assert_eq!(
        workspace
            .read("docker/containers/automagik-tunnel/token.sha256")
            .trim(),
        sha256_hex(TOKEN.as_bytes())
    );
    assert_eq!(workspace.read("run/tunnel/token"), TOKEN);
    let mode = |path: &str| {
        fs::metadata(workspace.dir.join(path))
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("run/tunnel/token"), 0o400);
    assert_eq!(mode("run/tunnel"), 0o700);
    assert_eq!(mode("run"), 0o700);

    // Running is not registered: that is said only once cloudflared has said it.
    says(
        &workspace,
        "the tunnel is running and has not registered with Cloudflare yet",
    );
    fs::write(
        workspace.dir.join("docker/containers/automagik-tunnel/log"),
        "2026-01-01T00:00:00Z INF Registered tunnel connection connIndex=0\n",
    )
    .expect("the tunnel's log");
    says(
        &workspace,
        "the gate is healthy (HTTP 401 on its loopback port 3082); the tunnel is running and has registered with Cloudflare; reach cloudflare: public address https://team.example.org, sign-in by Cloudflare Access",
    );

    // No port is published and no container is on the host's network; nothing but the three was started; and the
    // token is in no output, no file outside the machine's memory and no command line.
    let calls = workspace.read("docker/calls.log");
    for forbidden in [
        " -p ",
        "--publish",
        "--network host",
        "--privileged",
        "AUTOMAGIK_PUBLIC_URL",
    ] {
        assert!(!calls.contains(forbidden), "{forbidden}");
    }
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("run "))
            .count(),
        3
    );
    let written = workspace.everything_written();
    assert!(!written.contains(TOKEN), "the token was written somewhere");
    assert!(written.contains("the tunnel is started from"));
    // The e-mail addresses are no secret, and still the console carries only how many there are.
    assert!(!workspace.output().contains("owner@example.com"));

    // The keeper stops with the machine; the containers are Docker's to stop.
    assert_eq!(workspace.stop(), Some(0));
    assert!(workspace.output().contains("the keeper stops"));
    assert!(
        workspace
            .dir
            .join("docker/containers/automagik-server/running")
            .exists()
    );
}

/// One SIGTERM stops the keeper, at whatever moment it comes.
///
/// bash 5.2 can lose a signal that a trap with a command in it was to take. When the signal comes while bash is
/// between two commands and the next thing it does is look for the end of a `$( )` in a word, bash runs the trap
/// there and reads the trap's own text as if it stood inside that `$( )`: "unexpected EOF while looking for matching
/// `)'". The trap's command is not run. A keeper whose trap set a flag for its loop to read then ran on as if nothing
/// had been sent, or ended at once without its last line, or was aborted by bash. bash 5.3 does not do this.
///
/// So this test can fail only where the keeper runs under a bash that has the fault, and it says on standard error
/// which bash ran it. Each stop is one chance: the keeper is stopped many times, at moments spread over its look, with
/// next to no pause between two looks so that the signal seldom finds it at rest.
#[test]
fn one_sigterm_stops_the_keeper_at_whatever_moment_it_comes() {
    const STOPS: u32 = 40;
    let bash = bash_version();
    // Written past the test harness's capture, so that a run that passes still says which bash it was.
    {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "one_sigterm_stops_the_keeper_at_whatever_moment_it_comes: the keeper runs under {bash}"
        );
    }
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.tick = "0.01";
    workspace.secret(TOKEN);
    for stop in 0..STOPS {
        workspace.start();
        says(&workspace, "status: the server is healthy");
        // A different moment of the look each time.
        std::thread::sleep(Duration::from_millis(u64::from(stop * 7 % 60)));
        let code = workspace.stop();
        let output = workspace.output();
        assert_eq!(
            code,
            Some(0),
            "stop {stop} of {STOPS}, under {bash}: the keeper did not end with code 0. It said:\n{output}"
        );
        assert!(
            output.ends_with(
                "the keeper stops; the three containers run on until the machine stops them\n"
            ),
            "stop {stop} of {STOPS}, under {bash}: the keeper ended without its last line. It said:\n{output}"
        );
        assert!(
            !output.contains("unexpected EOF"),
            "stop {stop} of {STOPS}, under {bash}: bash could not read the keeper's trap. It said:\n{output}"
        );
    }
}

/// The processes whose parent is `parent`, as /proc lists them now.
fn children_of(parent: u32) -> Vec<u32> {
    let parent = parent.to_string();
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            // "pid (name) state parent ...": the name may hold anything, so the fields are read from its end.
            let stat = fs::read_to_string(entry.path().join("stat")).ok()?;
            let (_, rest) = stat.rsplit_once(") ")?;
            (rest.split(' ').nth(1) == Some(parent.as_str()))
                .then(|| entry.file_name().to_string_lossy().parse().ok())
                .flatten()
        })
        .collect()
}

/// A stop that reaches the keeper's child before the keeper is still a stop.
///
/// The keeper's service has no KillMode of its own, so systemd sends SIGTERM to every process of it, in no order it
/// promises. When the child is ended first, the keeper finds it gone before its own signal has come. It then says its
/// last line and ends with code 0, as for its own signal: ending with the child's code (143) would have systemd
/// record a stop that was asked for as a failure.
#[test]
fn a_stop_that_reaches_the_keepers_child_first_is_still_a_stop() {
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.secret(TOKEN);
    // The keeper's own signal follows at once, a moment later, and long after the keeper has ended by itself.
    for gap in [0, 2, 10, 300] {
        workspace.start();
        says(&workspace, "status: the server is healthy");
        let keeper = workspace.child.as_ref().expect("the keeper").id();
        let children = children_of(keeper);
        assert_eq!(
            children.len(),
            1,
            "the keeper has one child, the keeping: {children:?}"
        );
        let sent = Command::new(which("bash"))
            .arg("-c")
            .arg(format!("kill -TERM {}", children[0]))
            .status()
            .expect("bash");
        assert!(sent.success(), "the keeper's child was sent SIGTERM");
        std::thread::sleep(Duration::from_millis(gap));
        let code = workspace.stop();
        let output = workspace.output();
        assert_eq!(
            code,
            Some(0),
            "the child was signalled {gap} ms before the keeper, which said:\n{output}"
        );
        assert!(
            output.ends_with(
                "the keeper stops; the three containers run on until the machine stops them\n"
            ),
            "the child was signalled {gap} ms before the keeper, which said:\n{output}"
        );
    }
}

/// The functions of a shell script that is written as the shipped ones are: `name() {` on a line of its own, down to
/// the `}` in the first column, or the whole function on one line. Each with its lines, in order.
fn shell_functions(text: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut functions = std::collections::BTreeMap::new();
    let mut open: Option<(String, Vec<String>)> = None;
    for line in text.lines() {
        if let Some((_, lines)) = open.as_mut() {
            if line == "}" {
                let (name, lines) = open.take().expect("an open function");
                functions.insert(name, lines);
            } else {
                lines.push(line.to_string());
            }
            continue;
        }
        let Some((name, rest)) = line.split_once("() {") else {
            continue;
        };
        let named = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !named {
            continue;
        }
        if rest.is_empty() {
            open = Some((name.to_string(), Vec::new()));
        } else {
            functions.insert(name.to_string(), vec![rest.to_string()]);
        }
    }
    functions
}

/// The lines of a piece of shell with what bash does not expand taken out: the text between single quotes, also when
/// it runs over several lines, and comments. What stands between double quotes stays, since bash expands it.
fn expanded_text(lines: &[String]) -> Vec<String> {
    #[derive(PartialEq)]
    enum In {
        Plain,
        Single,
        Double,
    }
    let mut state = In::Plain;
    let mut out = Vec::new();
    for line in lines {
        let mut kept = String::new();
        let mut chars = line.chars();
        let mut before = ' ';
        while let Some(c) = chars.next() {
            match state {
                In::Single => {
                    if c == '\'' {
                        state = In::Plain;
                    }
                }
                In::Double => {
                    kept.push(c);
                    if c == '\\' {
                        kept.extend(chars.next());
                    } else if c == '"' {
                        state = In::Plain;
                    }
                }
                In::Plain => {
                    if c == '#' && before.is_whitespace() {
                        break;
                    }
                    match c {
                        '\'' => state = In::Single,
                        '"' => {
                            kept.push(c);
                            state = In::Double;
                        }
                        '\\' => {
                            kept.push(c);
                            kept.extend(chars.next());
                        }
                        _ => kept.push(c),
                    }
                }
            }
            before = c;
        }
        out.push(kept);
    }
    out
}

/// Whether a line of shell, as [`expanded_text`] leaves it, runs a command substitution or a process substitution.
/// Arithmetic alone does not.
fn substitutes(code: &str) -> bool {
    code.replace("$((", "").contains("$(")
        || code.contains('`')
        || code.contains("<(")
        || code.contains(">(")
}

/// The command of a trap that runs one when a signal comes, or nothing for a line that sets no such trap. A trap on
/// EXIT alone is not one: it is run as the shell ends. Neither is one that ignores a signal or puts its trap down:
/// there is no text to read.
fn trap_command(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix("trap ")?;
    let (command, signals) = match rest.strip_prefix('\'') {
        Some(quoted) => quoted.split_once('\'').unwrap_or((quoted, "")),
        None => rest.split_once(' ').unwrap_or((rest, "")),
    };
    (!command.is_empty()
        && command != "-"
        && signals.split_whitespace().any(|signal| signal != "EXIT"))
    .then_some(command)
}

/// Why a script's traps are not safe from the fault of bash 5.2 that
/// `one_sigterm_stops_the_keeper_at_whatever_moment_it_comes` describes, one sentence for each place; empty when they
/// are. The rule: a trap that runs a command for a signal is set inside a function, its command runs no substitution,
/// and from that line to the function's end neither the function nor any function it calls runs one. A function it
/// starts as a child (`name &`) is another process, which the rule does not reach: it must set no such trap of its
/// own, and then it has none, because a child puts down the traps it was born with.
///
/// It reads the scripts as text, the way the shipped ones are written, and it can be fooled. It does not see:
/// - a function written `function name {`, or one whose closing `}` is not in the first column;
/// - a trap set in the middle of a line (`condition && trap ...`);
/// - what runs after the function that set the trap has returned to its caller, or in a loop that goes back above
///   the trap's line;
/// - what `source` and `eval` run, and a function called through a variable;
/// - a here-document, which it reads as ordinary lines, and `$'...'`, which it reads as plain single quotes.
fn unsafe_traps(file: &str, text: &str) -> Vec<String> {
    let functions = shell_functions(text);
    let mut found = Vec::new();
    let inside: Vec<&String> = functions.values().flatten().collect();
    for line in text.lines() {
        if trap_command(line).is_some() && !inside.contains(&&line.to_string()) {
            found.push(format!(
                "{file}: `{}` is set outside every function",
                line.trim()
            ));
        }
    }
    for (name, lines) in &functions {
        for (at, line) in lines.iter().enumerate() {
            let Some(command) = trap_command(line) else {
                continue;
            };
            if substitutes(command) {
                found.push(format!(
                    "{file}: {name} sets `{}`, whose own command runs a substitution",
                    line.trim()
                ));
            }
            // The function's own lines after the trap, then every function those lines call, and theirs.
            let mut read = vec![name.clone()];
            let mut waiting: Vec<(String, Vec<String>)> =
                vec![(name.clone(), lines[at + 1..].to_vec())];
            while let Some((from, body)) = waiting.pop() {
                for (code, written) in expanded_text(&body).iter().zip(&body) {
                    if substitutes(code) {
                        found.push(format!(
                            "{file}: {name} sets `{}` and then, in {from}, runs `{}`",
                            line.trim(),
                            written.trim()
                        ));
                    }
                    // `name &` starts a child, which is another process. `name &&` does not.
                    let ends = code.trim_end();
                    if ends.ends_with('&') && !ends.ends_with("&&") {
                        continue;
                    }
                    for word in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                        if let Some(called) = functions.get(word)
                            && !read.contains(&word.to_string())
                        {
                            read.push(word.to_string());
                            waiting.push((word.to_string(), called.clone()));
                        }
                    }
                }
            }
        }
    }
    found
}

/// No script a template ships takes a signal in a process that runs a substitution.
///
/// This is the same fault as in `one_sigterm_stops_the_keeper_at_whatever_moment_it_comes`, read from the scripts
/// instead of waited for: that test fails only under a bash that has the fault and only when a signal lands in a gap
/// a few instructions wide, and this one fails on any machine as soon as a script is written that way again.
#[test]
fn no_shipped_script_takes_a_signal_in_a_process_that_runs_a_substitution() {
    // No script is left out now. A name goes here only for a script that is known to have the fault and is being
    // changed elsewhere; the test fails once such a script no longer has it.
    const NOT_YET: [&str; 0] = [];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let mut scripts: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("the templates")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sh"))
        .collect();
    scripts.sort();
    let names: Vec<String> = scripts
        .iter()
        .map(|path| {
            path.file_name()
                .expect("a name")
                .to_string_lossy()
                .to_string()
        })
        .collect();
    for script in [
        "automagik-workspace.sh",
        "gitlab-runner-pool.sh",
        "github-runner-pool.sh",
    ] {
        assert!(names.contains(&script.to_string()), "{script} is read");
    }
    let mut found = Vec::new();
    for (path, name) in scripts.iter().zip(&names) {
        let faults = unsafe_traps(name, &fs::read_to_string(path).expect("the script"));
        if NOT_YET.contains(&name.as_str()) {
            // The exception ends with the fault: a script that is listed and no longer has it fails here.
            assert!(
                !faults.is_empty(),
                "{name} is left out of this test as a script that still has the fault, and it has it no more: take \
                 its name out of NOT_YET"
            );
            continue;
        }
        found.extend(faults);
    }
    for name in NOT_YET {
        assert!(names.contains(&name.to_string()), "{name} is read");
    }
    assert!(
        found.is_empty(),
        "bash 5.2 can lose a signal whose trap runs a command, when the process that takes it runs a $( ): the \
         process that takes the signal must only start a child and wait for it.\n{}",
        found.join("\n")
    );

    // The rule finds the fault where it is known to be: a keeper that sets its flag by a trap and then keeps the
    // workspace itself, and a trap that a function it calls would undo.
    let keeper = "run() {\n  trap 'STOP=1' TERM INT\n  while [ -z \"$STOP\" ]; do\n    state=$(look)\n  done\n}\n";
    assert_eq!(unsafe_traps("keeper.sh", keeper).len(), 1);
    let called =
        "now() { date +%s; }\nlook() {\n  at=$(now)\n}\nrun() {\n  trap 'STOP=1' TERM\n  look\n}\n";
    assert_eq!(unsafe_traps("called.sh", called).len(), 1);
    let outside = "trap 'exit 143' TERM\nx=$(date)\n";
    assert_eq!(unsafe_traps("outside.sh", outside).len(), 1);
    // A function called on a line that ends `&&` is followed, and a trap whose own command substitutes is found.
    let and_then =
        "look() {\n  at=$(date)\n}\nrun() {\n  trap 'STOP=1' TERM\n  look &&\n    true\n}\n";
    assert_eq!(unsafe_traps("and.sh", and_then).len(), 1);
    let in_trap = "run() {\n  trap 'AT=$(date)' TERM\n  wait\n}\n";
    assert_eq!(unsafe_traps("in-trap.sh", in_trap).len(), 1);
    // What bash does not expand is no substitution: single quotes, on one line or over several, and a comment after
    // a command. What stands between double quotes is one.
    let quoted = "run() {\n  trap 'STOP=1' TERM\n  jq '.a | $(b)' file # not $(this) either\n  awk '\n    { print $(NF) }\n  ' file\n  wait # `no`\n}\n";
    assert_eq!(unsafe_traps("quoted.sh", quoted), Vec::<String>::new());
    let double = "run() {\n  trap 'STOP=1' TERM\n  say \"it's $(date)\"\n}\n";
    assert_eq!(unsafe_traps("double.sh", double).len(), 1);
    // And it lets pass what is safe: a child started with `&`, arithmetic, an EXIT trap, a trap put down.
    let safe = "keep() {\n  trap - TERM\n  state=$(look)\n}\nrun() {\n  name=$(hostname)\n  trap 'STOP=1' TERM\n  keep &\n  n=$((n + 1))\n  wait \"$!\"\n}\ntrap cleanup EXIT\n";
    assert_eq!(unsafe_traps("safe.sh", safe), Vec::<String>::new());
}

#[test]
fn a_new_token_replaces_the_tunnel_only_and_the_others_follow_the_server() {
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.secret(TOKEN);
    workspace.start();
    says(&workspace, "the tunnel is started from");

    workspace.secret(OTHER_TOKEN);
    says(
        &workspace,
        "TUNNEL_TOKEN changed: the tunnel is started again with the new one",
    );
    wait_for(&workspace, "the second tunnel to be running", || {
        workspace.started("automagik-tunnel", 2)
            && workspace
                .read("docker/containers/automagik-tunnel/token.sha256")
                .trim()
                == sha256_hex(OTHER_TOKEN.as_bytes())
    });
    assert_eq!(workspace.runs("automagik-server").len(), 1);
    assert_eq!(workspace.runs("automagik-gate").len(), 1);

    // The tunnel ends, as it does when Cloudflare refuses its token: that is said with what to do, and it is started
    // again after a pause, with the same token.
    workspace.end("automagik-tunnel", 1);
    says(
        &workspace,
        "the tunnel stopped (exit code 1); it is started again after a pause. When it keeps stopping, the usual cause is a token Cloudflare does not accept: set TUNNEL_TOKEN again",
    );
    wait_for(&workspace, "the third tunnel to be running", || {
        workspace.started("automagik-tunnel", 3)
    });

    // The gate ends, as it does on a server image that has no gate: said, and started again; the others stay.
    workspace.end("automagik-gate", 1);
    says(
        &workspace,
        "the gate stopped (exit code 1); it is started again after a pause.",
    );
    wait_for(&workspace, "the second gate to be running", || {
        workspace.started("automagik-gate", 2)
    });
    assert_eq!(workspace.runs("automagik-server").len(), 1);
    assert_eq!(workspace.runs("automagik-tunnel").len(), 3);

    // The server ends, and its network namespace with it: the gate and the tunnel are started again beside the new
    // server, which the fake docker would refuse had they been started before it.
    workspace.end("automagik-server", 137);
    says(
        &workspace,
        "the server stopped (exit code 137); it is started again after a pause, and the gate and the tunnel with it",
    );
    wait_for(&workspace, "all three again", || {
        workspace.runs("automagik-server").len() == 2
            && workspace.runs("automagik-gate").len() == 3
            && workspace.runs("automagik-tunnel").len() == 4
    });
    let calls = workspace.read("docker/calls.log");
    let at = |needle: &str| calls.rfind(needle).expect("the call");
    assert!(at("run -d --name automagik-server") < at("run -d --name automagik-gate"));
    assert!(at("run -d --name automagik-server") < at("run -d --name automagik-tunnel"));
    assert!(!calls.contains("cannot join"));
    assert!(!workspace.output().contains("cannot join"));
    // The new server comes from the image already here, verified when it was pulled: no second check, no pull.
    assert_eq!(calls.matches("cosign verify-attestation").count(), 1);
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("pull "))
            .count(),
        1
    );
    let written = workspace.everything_written();
    assert!(!written.contains(TOKEN) && !written.contains(OTHER_TOKEN));
    assert_eq!(workspace.stop(), Some(0));
}

/// accessEmails as text, one address or several separated by commas, reaches the gate unchanged, as one argument:
/// the gate trims each address and compares them without regard to case. The list form is
/// `the_keeper_starts_the_three_parts_in_one_namespace_and_never_shows_the_token`'s.
#[test]
fn access_emails_as_text_reach_the_gate_unchanged() {
    for (emails, count) in [
        ("Owner@Example.com", 1),
        (" owner@example.com , second.owner+ws@example.org", 2),
    ] {
        let mut value = settings_with_access(URL);
        value["accessEmails"] = json!(emails);
        let mut workspace = Workspace::new(&value);
        workspace.start();
        says(
            &workspace,
            &format!(
                "sign-in by Cloudflare Access (team {ACCESS_TEAM}, {count} e-mail address(es))"
            ),
        );
        says(&workspace, "the gate is started from");
        let gate = workspace.runs("automagik-gate");
        assert_eq!(gate.len(), 1);
        assert!(
            gate[0].contains(&format!(
                " -e AUTOMAGIK_GATE_ACCESS_AUD={ACCESS_AUDIENCE} -e AUTOMAGIK_GATE_ACCESS_EMAILS={emails} -v "
            )),
            "{}",
            gate[0]
        );
        // One argument: the fake docker found the image where it follows the options.
        assert_eq!(
            workspace
                .read("docker/containers/automagik-gate/image")
                .trim(),
            SERVER_IMAGE
        );
        assert_eq!(workspace.stop(), Some(0));
    }
}

/// The server's image is pulled only once its build provenance verifies. One that does not verify is never pulled
/// and nothing is started from it; the keeper says why, in the status line too, and tries again after a pause.
#[test]
fn a_server_image_whose_provenance_does_not_verify_is_not_pulled_and_nothing_starts() {
    let mut workspace = Workspace::new(&settings_with_access(URL));
    fs::write(
        workspace.dir.join("docker/cosign-fail"),
        "Error: no matching attestations: \nerror during command execution: no matching attestations: \n",
    )
    .expect("the failure");
    workspace.secret(TOKEN);
    workspace.start();
    let words = "the server is not started: its image's build provenance did not verify, so the image is not pulled (cosign says: error during command execution: no matching attestations: )";
    says(
        &workspace,
        &format!("{words}. It is tried again after a pause"),
    );
    says(
        &workspace,
        &format!("status: {words}; the gate is not running"),
    );
    wait_for(&workspace, "a second check", || {
        workspace
            .read("docker/calls.log")
            .matches(&cosign_call(SERVER_IMAGE))
            .count()
            >= 2
    });
    let calls = workspace.read("docker/calls.log");
    assert!(
        !calls
            .lines()
            .any(|line| line.starts_with("pull ") || line.starts_with("run ")),
        "{calls}"
    );
    // Once it verifies, it is pulled and everything starts.
    fs::remove_file(workspace.dir.join("docker/cosign-fail")).expect("mended");
    says(&workspace, "the gate is healthy (HTTP 401");
    assert_eq!(workspace.stop(), Some(0));

    // A pull that fails after the check: said, and nothing is started.
    let mut workspace = Workspace::new(&settings(URL));
    fs::write(
        workspace.dir.join("docker/fail-pull"),
        "Error response from daemon: manifest unknown\n",
    )
    .expect("the failure");
    workspace.start();
    says(
        &workspace,
        "the server's image could not be pulled: Error response from daemon: manifest unknown",
    );
    assert!(workspace.runs("automagik-server").is_empty());
    assert_eq!(workspace.stop(), Some(0));

    // No verifier on the machine: said, and nothing is pulled or started.
    let mut workspace = Workspace::new(&settings(URL));
    fs::remove_file(workspace.dir.join("verifier/cosign")).expect("no verifier");
    workspace.start();
    says(
        &workspace,
        &format!(
            "(the verifier {} is not on this machine: the first boot did not finish)",
            workspace.dir.join("verifier/cosign").display()
        ),
    );
    let calls = workspace.read("docker/calls.log");
    assert!(
        !calls.contains("pull ") && !calls.contains("run "),
        "{calls}"
    );
    assert_eq!(workspace.stop(), Some(0));
}

fn lane_workspace(failure: Option<&str>) -> Workspace {
    let mut settings = settings_with_access(URL);
    settings["serverImage"] = json!(format!("{LANE_IMAGE}@{INSTALL_DIGEST}"));
    settings["serverVersion"] = json!(INSTALL_VERSION);
    let workspace = Workspace::new(&settings);
    let record = |digest: &str| {
        json!({"schema":1, "image":LANE_IMAGE, "digest":digest,
               "ref":format!("{LANE_IMAGE}@{digest}"), "version":NEXT_VERSION})
        .to_string()
    };
    fs::write(workspace.dir.join("lane.json"), record(NEXT_DIGEST)).unwrap();
    let fixed_digest = if failure == Some("record") {
        INSTALL_DIGEST
    } else {
        NEXT_DIGEST
    };
    fs::write(workspace.dir.join("release.json"), record(fixed_digest)).unwrap();
    executable(
        &workspace.dir.join("bin/curl"),
        &format!(
            "#!{}\ncase ${{*: -1}} in\n */server-lane/server-image.json) record=lane.json ;;\n */v{NEXT_VERSION}/server-image.json) record=release.json ;;\n *api.github.com/repos/*) echo '{{\"id\":42}}'; exit ;;\n *) exit 22 ;;\nesac\ncat '{}/'\"$record\"\n",
            which("bash").display(),
            workspace.dir.display()
        ),
    );
    if failure == Some("provenance") {
        fs::write(
            workspace
                .dir
                .join(format!("docker/cosign-fail-{NEXT_DIGEST}")),
            "no matching attestation\n",
        )
        .unwrap();
    }
    if failure == Some("health") {
        fs::write(
            workspace
                .dir
                .join(format!("docker/health-automagik-gate-{NEXT_DIGEST}")),
            "502\n",
        )
        .unwrap();
    }
    for mount in ["data", "gate"] {
        fs::create_dir(workspace.dir.join(mount)).unwrap();
        fs::write(workspace.dir.join(mount).join("retained"), mount).unwrap();
    }
    workspace
}

fn lane_image_file(workspace: &Workspace, digest: &str) -> PathBuf {
    let image_file = format!("{LANE_IMAGE}@{digest}").replace(['/', ':', '@'], "_");
    workspace.dir.join("docker/images").join(image_file)
}

fn assert_lane_runs(workspace: &Workspace, digests: &[&str]) {
    for (name, mount) in [("automagik-server", "data"), ("automagik-gate", "gate")] {
        let runs = workspace.runs(name);
        assert_eq!(runs.len(), digests.len(), "{runs:?}");
        for (run, digest) in runs.iter().zip(digests) {
            assert!(run.contains("--pull never"), "{run}");
            let image = format!("{LANE_IMAGE}@{digest}");
            assert!(run.split_whitespace().any(|word| word == image), "{run}");
            let source = workspace.dir.join(mount);
            assert!(
                run.contains(&format!("-v {}:/data ", source.display())),
                "{run}"
            );
        }
        assert_eq!(workspace.read(&format!("{mount}/retained")), mount);
    }
    let install = workspace.read("etc/settings.json");
    assert_eq!(
        serde_json::from_str::<Value>(&install).unwrap()["serverImage"],
        format!("{LANE_IMAGE}@{INSTALL_DIGEST}")
    );
}

fn assert_keeper_recovers_from_a_hung_follow_command(command: &str, message: &str) {
    let mut workspace = lane_workspace(None);
    workspace.secret(TOKEN);
    let hang = workspace
        .dir
        .join(format!("docker/{command}-hang-{NEXT_DIGEST}"));
    assert!(
        Command::new(which("mkfifo"))
            .arg(&hang)
            .status()
            .unwrap()
            .success()
    );
    workspace.start();
    wait_for(&workspace, "the lane command to hang", || {
        hang.with_extension("started").exists()
    });
    workspace.end("automagik-gate", 1);
    workspace.end("automagik-tunnel", 1);
    let timeout = format!("follow: {message}: timed out after 2 seconds");
    says(&workspace, &timeout);
    wait_for(&workspace, "the gate and tunnel to restart", || {
        workspace.started("automagik-gate", 2) && workspace.started("automagik-tunnel", 2)
    });
    wait_for(&workspace, "a status line after the timeout", || {
        workspace
            .output()
            .split_once(&timeout)
            .is_some_and(|(_, after)| {
                after.lines().any(|line| {
                    line.contains("status:")
                        && line.contains("the gate is healthy")
                        && line.contains("the tunnel is running")
                })
            })
    });
    assert!(!lane_image_file(&workspace, NEXT_DIGEST).exists());
    assert!(!workspace.dir.join("follow.json").exists());
    assert_eq!(workspace.runs("automagik-server").len(), 1);
    if command == "cosign" {
        let calls = workspace.read("docker/calls.log");
        assert!(!calls.contains(&format!("pull -q {LANE_IMAGE}@{NEXT_DIGEST}")));
    }
    fs::remove_file(hang).unwrap();
    says(&workspace, "follow: 3.161.0 is healthy");
    assert!(!workspace.output().contains("Killed"));
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_keeper_supervises_and_retries_after_a_lane_provenance_timeout() {
    assert_keeper_recovers_from_a_hung_follow_command(
        "cosign",
        "build provenance for 3.161.0 failed; leaving the image unpulled",
    );
}

#[test]
fn the_keeper_supervises_and_retries_after_a_lane_pull_timeout() {
    assert_keeper_recovers_from_a_hung_follow_command(
        "pull",
        "the verified image for 3.161.0 could not be pulled",
    );
}

#[test]
fn the_workspace_follows_a_verified_newer_server_lane_and_keeps_its_data() {
    let mut workspace = lane_workspace(None);
    workspace.start();
    says(&workspace, "follow: 3.161.0 is healthy");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST, NEXT_DIGEST]);
    let calls = workspace.read("docker/calls.log");
    let next = format!("{LANE_IMAGE}@{NEXT_DIGEST}");
    let verified = calls.find(&cosign_call(&next)).expect("provenance checked");
    let pulled = calls
        .find(&format!("pull -q {next}"))
        .expect("new digest pulled");
    assert!(verified < pulled, "{calls}");
    assert_eq!(workspace.stop(), Some(0));
    workspace.start();
    says(&workspace, "the server is healthy");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST, NEXT_DIGEST]);
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_workspace_does_not_pull_a_mismatched_or_unverified_lane_digest() {
    for (failure, reason) in [
        ("record", "fixed release record disagrees"),
        ("provenance", "no matching attestation"),
    ] {
        let mut workspace = lane_workspace(Some(failure));
        workspace.start();
        says(&workspace, reason);
        assert_lane_runs(&workspace, &[INSTALL_DIGEST]);
        let calls = workspace.read("docker/calls.log");
        let next = format!("{LANE_IMAGE}@{NEXT_DIGEST}");
        assert!(!calls.contains(&format!("pull -q {next}")), "{calls}");
        assert_eq!(calls.contains(&cosign_call(&next)), failure == "provenance");
        assert_eq!(workspace.stop(), Some(0));
    }
}

#[test]
fn the_workspace_ignores_older_and_equal_lane_versions_even_with_another_digest() {
    for version in ["3.159.9", INSTALL_VERSION] {
        let mut workspace = lane_workspace(None);
        let mut lane: Value = serde_json::from_str(&workspace.read("lane.json")).unwrap();
        lane["version"] = json!(version);
        fs::write(workspace.dir.join("lane.json"), lane.to_string()).unwrap();
        workspace.start();
        says(
            &workspace,
            &format!("follow: the server lane names {version}; keeping {INSTALL_VERSION}"),
        );
        assert_lane_runs(&workspace, &[INSTALL_DIGEST]);
        assert!(!workspace.read("docker/calls.log").contains(NEXT_DIGEST));
        assert!(!workspace.dir.join("follow.json").exists());
        assert_eq!(workspace.stop(), Some(0));
    }
}

#[test]
fn restarting_the_keeper_resumes_a_recorded_move() {
    let mut workspace = lane_workspace(None);
    fs::remove_file(workspace.dir.join("lane.json")).unwrap();
    workspace.start();
    says(&workspace, "follow: the server lane could not be read");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST]);
    assert_eq!(workspace.stop(), Some(0));

    // Model a stop after the verified pull and the state write, before the old containers were removed.
    fs::write(lane_image_file(&workspace, NEXT_DIGEST), "").unwrap();
    let state = json!({
        "schema": 1,
        "checking": "move",
        "current": { "ref": format!("{LANE_IMAGE}@{NEXT_DIGEST}"), "version": NEXT_VERSION },
        "previous": { "ref": format!("{LANE_IMAGE}@{INSTALL_DIGEST}"), "version": INSTALL_VERSION },
    });
    fs::write(workspace.dir.join("follow.json"), state.to_string()).unwrap();
    workspace.start();
    says(&workspace, "follow: 3.161.0 is healthy");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST, NEXT_DIGEST]);
    let settled: Value = serde_json::from_str(&workspace.read("follow.json")).unwrap();
    assert!(settled.get("checking").is_none());
    assert_eq!(settled["current"], state["current"]);
    assert_eq!(settled["previous"], state["previous"]);
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_workspace_rolls_back_when_the_new_gate_is_unhealthy_and_keeps_its_data() {
    let mut workspace = lane_workspace(Some("health"));
    workspace.start();
    says(&workspace, "follow: back on 3.160.2, healthy");
    says(&workspace, "was already rolled back");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST, NEXT_DIGEST, INSTALL_DIGEST]);
    let calls = workspace.read("docker/calls.log");
    assert_eq!(
        calls
            .matches(&format!("pull -q {LANE_IMAGE}@{INSTALL_DIGEST}"))
            .count(),
        1
    );
    assert_eq!(
        calls
            .matches(&format!("pull -q {LANE_IMAGE}@{NEXT_DIGEST}"))
            .count(),
        1
    );
    assert!(calls.contains(&format!("image rm {LANE_IMAGE}@{NEXT_DIGEST}\n")));
    assert!(!lane_image_file(&workspace, NEXT_DIGEST).exists());
    assert!(lane_image_file(&workspace, INSTALL_DIGEST).exists());
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_corrupt_follow_state_reports_how_to_restart_from_the_install_image() {
    let mut workspace = lane_workspace(None);
    fs::remove_file(workspace.dir.join("lane.json")).unwrap();
    let path = workspace.dir.join("follow.json");
    let corrupt = "{ broken";
    fs::write(&path, corrupt).unwrap();
    workspace.start();
    says(
        &workspace,
        &format!(
            "the follow state {} cannot be read. Removing this file starts again from settings.serverImage",
            path.display()
        ),
    );
    let calls = workspace.read("docker/calls.log");
    assert!(
        !calls.contains("pull ") && !calls.contains("run "),
        "{calls}"
    );
    assert_eq!(workspace.read("follow.json"), corrupt);

    fs::remove_file(path).unwrap();
    says(&workspace, "follow: the server lane could not be read");
    assert_lane_runs(&workspace, &[INSTALL_DIGEST]);
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_part_that_is_not_healthy_and_a_start_that_fails_are_said_in_words() {
    // 200 without a sign-in is not health: the sign-in fence is what a healthy part shows.
    let mut workspace = Workspace::new(&settings(URL));
    workspace.health("automagik-server", 200);
    workspace.health("automagik-gate", 0);
    workspace.start();
    says(
        &workspace,
        "the server is NOT healthy: its loopback port 3081 answers HTTP 200 without a sign-in, so its sign-in fence is not up",
    );
    says(
        &workspace,
        "the gate is running and does not answer on its loopback port 3082 yet",
    );
    workspace.health("automagik-server", 503);
    says(
        &workspace,
        "the server is NOT healthy: its loopback port 3081 answers HTTP 503, and a healthy server answers 401",
    );
    workspace.health("automagik-server", 401);
    workspace.health("automagik-gate", 401);
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); the gate is healthy (HTTP 401 on its loopback port 3082)",
    );
    assert_eq!(workspace.stop(), Some(0));

    // Docker cannot start the server (its image cannot be pulled): Docker's last line is said, it is tried again,
    // and neither the gate nor the tunnel is started without it.
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.secret(TOKEN);
    fs::write(
        workspace.dir.join("docker/fail-automagik-server"),
        "Unable to find image locally\ndocker: Error response from daemon: manifest unknown\n",
    )
    .expect("the failure");
    workspace.start();
    says(
        &workspace,
        "the server did not start: docker: Error response from daemon: manifest unknown",
    );
    says(
        &workspace,
        "status: the server is not running; the gate is not running; the tunnel is not running",
    );
    wait_for(&workspace, "a second try", || {
        workspace.runs("automagik-server").len() >= 2
    });
    assert!(workspace.runs("automagik-gate").is_empty());
    assert!(workspace.runs("automagik-tunnel").is_empty());
    fs::remove_file(workspace.dir.join("docker/fail-automagik-server")).expect("mended");
    says(&workspace, "the gate is healthy (HTTP 401");
    says(&workspace, "the tunnel is started from");
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn settings_that_cannot_be_used_are_said_in_words_and_nothing_is_started() {
    let access = |team: &str, audience: &str, emails: Value| json!({ "accessTeamDomain": team, "accessAudience": audience, "accessEmails": emails });
    let cases: [(Value, &str); 31] = [
        (
            json!({ "serverImage": "registry.example/server:latest" }),
            "settings.serverImage is an image by digest",
        ),
        (
            json!({ "publicUrl": "http://team.example.org" }),
            "settings.publicUrl is the workspace's exact public origin: https://<host name>",
        ),
        // The gate takes an exact origin, as a browser writes it: a closing slash or a path is not one, nor is
        // https's own port written out, a port that is none, or one with a leading 0. The gate would stop on each.
        (
            json!({ "publicUrl": "https://team.example.org/" }),
            "with no path or closing slash",
        ),
        (
            json!({ "publicUrl": "https://team.example.org:443" }),
            "a port only when it is not 443",
        ),
        (
            json!({ "publicUrl": "https://team.example.org:99999" }),
            "(1 to 65535, written without a leading 0)",
        ),
        (
            json!({ "publicUrl": "https://team.example.org:08443" }),
            "(1 to 65535, written without a leading 0)",
        ),
        (
            json!({ "publicUrl": "https://team.example.org/?next=1" }),
            "settings.publicUrl is the workspace's exact public origin",
        ),
        (
            json!({ "publicUrl": "https://user@team.example.org" }),
            "settings.publicUrl is the workspace's exact public origin",
        ),
        (
            json!({ "publicUrl": "https://team.example.org -e OTHER=1" }),
            "settings.publicUrl is the workspace's exact public origin",
        ),
        // The Access settings: all three or none, each of its own shape, and only beside a public address.
        (
            json!({ "accessTeamDomain": ACCESS_TEAM }),
            "settings.accessTeamDomain, settings.accessAudience and settings.accessEmails go together: set all three, or none (the gate does not start with one or two)",
        ),
        (
            json!({ "accessAudience": ACCESS_AUDIENCE, "accessEmails": ["owner@example.com"] }),
            "go together: set all three, or none",
        ),
        (
            access(ACCESS_TEAM, ACCESS_AUDIENCE, json!([])),
            "go together: set all three, or none",
        ),
        (
            access(
                "https://example.cloudflareaccess.com",
                ACCESS_AUDIENCE,
                json!(["owner@example.com"]),
            ),
            "settings.accessTeamDomain is the Cloudflare Access team's host name alone, in lower case and without https://: <team>.cloudflareaccess.com",
        ),
        // A team domain is Cloudflare's, never another host: the gate fetches its signing keys from it.
        (
            access(
                "team.example.com",
                ACCESS_AUDIENCE,
                json!(["owner@example.com"]),
            ),
            "<team>.cloudflareaccess.com",
        ),
        (
            access(ACCESS_TEAM, "short", json!(["owner@example.com"])),
            "settings.accessAudience is the Access application's audience tag",
        ),
        // One entry is one address: two in one entry would be two for the gate and one in the count.
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!(["owner@example.com,other@example.org"]),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses: one, or several separated by commas (owner@example.com, second@example.com), or a list with one address in each entry",
        ),
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!(["owner@example.com\nother@example.org"]),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses: one, or several separated by commas (owner@example.com, second@example.com), or a list with one address in each entry",
        ),
        // As text, every piece between two commas is one address: one that is not, or nothing between two commas,
        // would stop the gate, so the keeper refuses it first. Seventeen are too many, as in a list.
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!("owner@example.com, not-an-address"),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses: one, or several separated by commas",
        ),
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!("owner@example.com,,other@example.org"),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses",
        ),
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!("owner@example.com; other@example.org"),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses",
        ),
        (
            access(
                ACCESS_TEAM,
                ACCESS_AUDIENCE,
                json!(vec!["owner@example.com"; 17].join(",")),
            ),
            "settings.accessEmails is 1 to 16 e-mail addresses",
        ),
        // Text of spaces alone is not set, as an empty list is.
        (
            access(ACCESS_TEAM, ACCESS_AUDIENCE, json!("   ")),
            "go together: set all three, or none",
        ),
        (
            {
                let mut value = access(ACCESS_TEAM, ACCESS_AUDIENCE, json!(["owner@example.com"]));
                value["publicUrl"] = json!("");
                value
            },
            "the Cloudflare Access settings need settings.publicUrl",
        ),
        // An address that is not text is not "not set".
        (
            json!({ "publicUrl": 5 }),
            "settings.publicUrl is the workspace's exact public origin",
        ),
        // The gate takes no IP address as its origin, and no passkey belongs to one.
        (
            json!({ "publicUrl": "https://192.0.2.10" }),
            "settings.publicUrl is a name, not an IP address",
        ),
        // The member runner is on or off, and nothing else.
        (
            json!({ "memberRunner": "yes" }),
            "settings.memberRunner is true (members' commands run under uids of their own, through the member runner) or false",
        ),
        // The reach is one of two words.
        (
            json!({ "reach": "lan" }),
            "settings.reach is how the workspace is reached: \"cloudflare\" (a Cloudflare Tunnel; also when it is left out) or \"tailnet\"",
        ),
        // On a tailnet the address is the machine's own tailnet name, on port 443 and no other, and never the
        // empty address the template ships; and the gate signs its owner in itself, so the Access settings have no
        // place.
        (
            json!({ "reach": "tailnet" }),
            "with settings.reach \"tailnet\", settings.publicUrl is the machine's own tailnet address: https://<machine>.<tailnet>.ts.net",
        ),
        (
            json!({ "reach": "tailnet", "publicUrl": "https://workspace1.tail0example.ts.net:8443" }),
            "in lower case, with no port and no path",
        ),
        (
            json!({ "reach": "tailnet", "publicUrl": "" }),
            "settings.publicUrl is the machine's own tailnet address",
        ),
        (
            {
                let mut value = access(ACCESS_TEAM, ACCESS_AUDIENCE, json!(["owner@example.com"]));
                value["reach"] = json!("tailnet");
                value["publicUrl"] = json!(TAILNET_URL);
                value
            },
            "the Cloudflare Access settings do not go with settings.reach \"tailnet\"",
        ),
    ];
    for (change, words) in cases {
        let mut value = settings(URL);
        for (key, replaced) in change.as_object().expect("an object") {
            value[key] = replaced.clone();
        }
        let mut workspace = Workspace::new(&value);
        workspace.secret(TOKEN);
        workspace.start();
        says(&workspace, words);
        says(
            &workspace,
            "workspace team1 does not start: its settings cannot be used: ",
        );
        says(&workspace, "Propose corrected settings with service_update");
        assert_eq!(workspace.stop(), Some(0));
        assert_eq!(workspace.read("docker/calls.log"), "", "{words}");

        // The first boot says the same on the console, where service_logs reads, and installs the keeper so that
        // the reason is said again at every start.
        let output = workspace.command(None).output().expect("the first boot");
        assert!(output.status.success());
        let console = workspace.read("console.log");
        assert!(
            console.contains("first boot: the settings cannot be used: ")
                && console.contains(words),
            "{words}: {console}"
        );
        assert!(workspace.dir.join("installed").exists());
    }
    // No settings at all: said too.
    let mut workspace = Workspace::new(&json!({}));
    fs::remove_file(workspace.dir.join("etc/settings.json")).expect("removed");
    workspace.start();
    says(
        &workspace,
        "the settings are missing or are not one JSON object",
    );
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn with_reach_tailnet_the_node_takes_the_tunnels_place_and_the_gate_takes_its_first_claim_on_its_main_port()
 {
    let mut workspace = Workspace::new(&tailnet_settings());
    // A tunnel token that is there all the same is not this reach's secret: no connector is started with it.
    workspace.secret(TOKEN);
    workspace.start();
    says(
        &workspace,
        "workspace team1: the server and the gate on loopback port 3082 in one network namespace, and the tailnet node in one of its own, reaching the gate through the relay alone; reach tailnet: https://workspace1.tail0example.ts.net, sign-in by passkey",
    );
    says(
        &workspace,
        "the tailnet node waits for TAILSCALE_AUTHKEY (service_secret_set, then instance_start)",
    );
    // The server gets its private homes and pinned pnpm. The gate gets its origin, port and remote claim,
    // and none of the three Access settings.
    let data = workspace.dir.join("data");
    let gate_data = workspace.dir.join("gate");
    assert_eq!(
        workspace.runs("automagik-server"),
        [format!(
            "run -d --name automagik-server --pull never --restart no -v {}:/data {} {SERVER_IMAGE}",
            data.display(),
            server_environment()
        )]
    );
    assert_eq!(
        workspace.runs("automagik-gate"),
        [format!(
            "run -d --name automagik-gate --pull never --network container:automagik-server --restart no --read-only --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /nodejs/bin/node -e AUTOMAGIK_GATE_ENABLED=1 -e AUTOMAGIK_GATE_ORIGIN={TAILNET_URL} -e AUTOMAGIK_GATE_PORT=3082 -e AUTOMAGIK_GATE_CLAIM=remote -v {}:/data -v {}:/dsh:ro {SERVER_IMAGE} /opt/automagik/gate-entrypoint.mjs",
            gate_data.display(),
            data.display()
        )]
    );
    assert!(workspace.runs("automagik-tailnet").is_empty());
    // The one way from the node to the workspace: a private network that is internal, the server's place on it,
    // and the relay in the server's namespace, listening on that one address and copying bytes to the gate's
    // loopback port. It is the server image's own node, read-only, with no capability.
    says(
        &workspace,
        "the relay to the gate is started: 10.88.0.2:3082 on the private network, to the gate's loopback port",
    );
    let calls = workspace.read("docker/calls.log");
    let relay = workspace.runs("automagik-relay");
    assert_eq!(relay.len(), 1);
    assert!(relay[0].starts_with(&format!(
        "run -d --name automagik-relay --pull never --network container:automagik-server --restart no --read-only --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /nodejs/bin/node {SERVER_IMAGE} -e const net=require(\"net\");"
    )));
    assert!(relay[0].ends_with(".listen(Number(port),ip) 10.88.0.2 3082"));
    assert!(relay[0].contains("net.connect(Number(port),\"127.0.0.1\")"));
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("network c"))
            .collect::<Vec<_>>(),
        [
            "network create --internal automagik-relay",
            "network connect automagik-relay automagik-server"
        ]
    );

    // The gate, as the test plays it, has written its claim code into its own data. The status says that a first
    // claim is waited for, from the file being there; the code in it is never read.
    fs::write(gate_data.join("claim-code"), format!("{CLAIM_CODE}\n")).expect("the claim code");
    says(
        &workspace,
        "reach tailnet: https://workspace1.tail0example.ts.net, sign-in by passkey, waiting for its first claim",
    );

    // The key arrives, as a file with a line break at its end.
    workspace.secret_named("TAILSCALE_AUTHKEY", &format!("{AUTHKEY}\n"));
    says(&workspace, "the tailnet node is started from");
    let key_dir = workspace.dir.join("run/tailnet");
    assert_eq!(
        workspace.runs("automagik-tailnet"),
        [format!(
            "run -d --name automagik-tailnet --network bridge --restart no --cap-drop ALL --security-opt no-new-privileges:true -e TS_AUTHKEY=file:/run/arca-tailnet/authkey -e TS_AUTH_ONCE=true -e TS_USERSPACE=true -e TS_STATE_DIR=/var/lib/tailscale -e TS_SOCKET=/tmp/tailscaled.sock -e TS_HOSTNAME=workspace1 -e TS_SERVE_CONFIG=/run/arca-tailnet/serve.json -e TS_ACCEPT_DNS=false -v {}:/var/lib/tailscale -v {}:/run/arca-tailnet:ro {}",
            workspace.dir.join("tailnet").display(),
            key_dir.display(),
            tailnet_image()
        )]
    );
    // The node has a network namespace of its own: it never joins the server's, where a Tailscale node in userspace
    // networking would hand every port of the workspace's loopback to the tailnet. Its one way in is the private
    // network, which it joins after it is made.
    assert!(!workspace.runs("automagik-tailnet")[0].contains("container:"));
    assert!(
        workspace
            .read("docker/calls.log")
            .contains("network connect automagik-relay automagik-tailnet\n")
    );
    assert_eq!(
        workspace
            .read("docker/containers/automagik-tailnet/netmode")
            .trim(),
        "bridge"
    );
    // The node found the key in its file, without the line break; the file is its user's alone, and so is its
    // state, which is on the machine's disk and outlives the container.
    assert_eq!(
        workspace
            .read("docker/containers/automagik-tailnet/token.sha256")
            .trim(),
        sha256_hex(AUTHKEY.as_bytes())
    );
    assert_eq!(workspace.read("run/tailnet/authkey"), AUTHKEY);
    let mode = |path: &str| {
        fs::metadata(workspace.dir.join(path))
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("run/tailnet/authkey"), 0o400);
    assert_eq!(mode("run/tailnet"), 0o700);
    assert_eq!(mode("tailnet"), 0o700);
    // All it serves: HTTPS on port 443 of its own tailnet name, every path to the relay's address, which is not
    // on any loopback. No other port, no Funnel.
    let serve = workspace.read("run/tailnet/serve.json");
    assert_eq!(
        serve,
        "{\"TCP\":{\"443\":{\"HTTPS\":true}},\"Web\":{\"${TS_CERT_DOMAIN}:443\":{\"Handlers\":{\"/\":{\"Proxy\":\"http://10.88.0.2:3082\"}}}}}\n"
    );
    assert!(!serve.contains("127.0.0.1") && !serve.contains("localhost"));
    let parsed: Value = serde_json::from_str(&serve).expect("the serve file is JSON");
    assert_eq!(parsed.as_object().expect("an object").len(), 2);
    assert!(parsed.get("AllowFunnel").is_none());

    // Started is not logged in: that is said once the node says it, with the name it serves.
    says(
        &workspace,
        "the tailnet node is running and is not logged in yet",
    );
    tailnet_status(&workspace, "Running", "workspace1.tail0example.ts.net.");
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); the gate is healthy (HTTP 401 on its loopback port 3082); the tailnet node is logged in and serves https://workspace1.tail0example.ts.net; reach tailnet: https://workspace1.tail0example.ts.net, sign-in by passkey, waiting for its first claim",
    );
    // A code older than the gate keeps one good is said, from the file's age alone.
    fs::File::options()
        .write(true)
        .open(gate_data.join("claim-code"))
        .expect("the claim code")
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(16 * 60))
        .expect("an older time");
    says(
        &workspace,
        "waiting for its first claim, with a claim code that is past its 15 minutes: a new one has to be made",
    );
    // The owner claims: the gate removes its code, and the status says claimed.
    fs::remove_file(gate_data.join("claim-code")).expect("claimed");
    says(&workspace, "sign-in by passkey, claimed");

    // A new key replaces the node only.
    workspace.secret_named("TAILSCALE_AUTHKEY", OTHER_AUTHKEY);
    says(
        &workspace,
        "TAILSCALE_AUTHKEY changed: the tailnet node is started again with the new one",
    );
    wait_for(&workspace, "the second node", || {
        workspace.runs("automagik-tailnet").len() == 2
            && workspace
                .read("docker/containers/automagik-tailnet/token.sha256")
                .trim()
                == sha256_hex(OTHER_AUTHKEY.as_bytes())
    });
    assert_eq!(workspace.runs("automagik-server").len(), 1);
    assert_eq!(workspace.runs("automagik-gate").len(), 1);
    assert_eq!(workspace.runs("automagik-relay").len(), 1);

    // No connector, no published port, no host network, no Access setting; the gate's claim-only port is named
    // nowhere; the claim code's file is never read; and neither secret nor the code is in any output or command.
    assert!(workspace.runs("automagik-tunnel").is_empty());
    let calls = workspace.read("docker/calls.log");
    for forbidden in [
        " -p ",
        "--publish",
        "--network host",
        "--privileged",
        "ACCESS",
        "3083",
        "claim-code",
        "run -d --name automagik-tunnel",
    ] {
        assert!(!calls.contains(forbidden), "{forbidden}");
    }
    assert!(!serve.contains("3083"));
    let output = workspace.output();
    for secret in [AUTHKEY, OTHER_AUTHKEY, TOKEN, CLAIM_CODE] {
        assert!(!output.contains(secret) && !calls.contains(secret));
    }
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_tailnet_node_that_is_not_logged_in_or_has_another_name_says_so() {
    let mut workspace = Workspace::new(&tailnet_settings());
    workspace.secret_named("TAILSCALE_AUTHKEY", AUTHKEY);
    // The tailnet did not take the key.
    tailnet_status(&workspace, "NeedsLogin", "");
    workspace.start();
    says(
        &workspace,
        "the tailnet node is NOT logged in: the tailnet did not take its key (used already, expired or revoked). Set TAILSCALE_AUTHKEY again (service_secret_set, then instance_start)",
    );
    // The key is good and the node waits for a person's approval.
    tailnet_status(&workspace, "NeedsMachineAuth", "");
    says(
        &workspace,
        "the tailnet node is NOT logged in yet: it waits for approval in the tailnet's admin console",
    );
    // The name was taken on the tailnet, so the node got another: the gate would refuse every request.
    tailnet_status(&workspace, "Running", "workspace1-1.tail0example.ts.net.");
    says(
        &workspace,
        "the tailnet node is logged in as workspace1-1.tail0example.ts.net, which is NOT the name in settings.publicUrl",
    );
    assert!(!workspace.output().contains("logged in and serves"));
    // The node ends: said, and started again; the server and the gate stay.
    workspace.end("automagik-tailnet", 1);
    says(
        &workspace,
        "the tailnet node stopped (exit code 1); it is started again after a pause. When it keeps stopping, the usual cause is a key the tailnet does not take (used already, expired or revoked): set TAILSCALE_AUTHKEY again",
    );
    wait_for(&workspace, "the second node", || {
        workspace.runs("automagik-tailnet").len() == 2
    });
    assert_eq!(workspace.runs("automagik-server").len(), 1);
    assert_eq!(workspace.runs("automagik-gate").len(), 1);
    assert!(!workspace.output().contains(AUTHKEY));
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_claim_code_has_one_reader_that_nothing_calls() {
    // The script names the one place that reads the gate's claim code, and calls it nowhere: its name appears in
    // its definition and in comments only.
    let text = fs::read_to_string(script()).expect("the script");
    let uses: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("read_claim_code") && !line.trim_start().starts_with('#'))
        .collect();
    assert_eq!(uses, ["read_claim_code() {"]);
    // It reads exactly the gate's own file, inside the gate's container.
    let body = text
        .split_once("read_claim_code() {")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .expect("the function")
        .0;
    assert!(body.contains("docker exec \"$GATE\" \"$IMAGE_NODE\""));
    assert!(body.contains("readFileSync('$CLAIM_CODE_FILE','utf8')"));
    assert!(text.contains("\nCLAIM_CODE_FILE=/data/claim-code "));
    // The claim state the keeper prints comes from the file's name and age, never from what is in it.
    assert!(!text.contains("cat \"$WS_GATE_DATA"));
    // The first boot of a tailnet workspace makes the node's state directory, its user's alone.
    let workspace = Workspace::new(&tailnet_settings());
    let output = workspace.command(None).output().expect("the first boot");
    assert!(output.status.success());
    assert_eq!(
        fs::metadata(workspace.dir.join("tailnet"))
            .expect("the state directory")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn without_the_access_settings_no_connector_is_started_beside_the_gate() {
    // A gate without the Access settings signs nobody in through the tunnel, and waits for a first claim on a port
    // of its own on the loopback a connector would share. So no connector is started, token or not: no route can
    // then reach that port, or anything else.
    let mut workspace = Workspace::new(&settings(URL));
    workspace.secret(TOKEN);
    workspace.start();
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); the gate is healthy (HTTP 401 on its loopback port 3082); the tunnel is not started: without the Cloudflare Access settings nobody could sign in through it; reach cloudflare: public address https://team.example.org, with no Cloudflare Access settings, so nobody can sign in through the tunnel",
    );
    // The gate is still the server's only door, with none of the three Access names and no claim mode of ours.
    let gate = workspace.runs("automagik-gate");
    assert_eq!(gate.len(), 1);
    assert!(gate[0].contains("-e AUTOMAGIK_GATE_ENABLED=1 -e AUTOMAGIK_GATE_ORIGIN=https://team.example.org -e AUTOMAGIK_GATE_PORT=3082 -v "));
    assert!(!gate[0].contains("ACCESS") && !gate[0].contains("CLAIM"));
    std::thread::sleep(Duration::from_millis(500));
    assert!(workspace.runs("automagik-tunnel").is_empty());
    assert!(!workspace.dir.join("run/tunnel").exists());
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_tailnet_node_outside_a_namespace_of_its_own_is_removed_and_never_called_serving() {
    // A Tailscale node in userspace networking hands every port it does not serve to the loopback it lives on. So a
    // node that joined the server's namespace (or the machine's) is removed on sight, with the reason, before
    // anything is said of what it serves.
    let mut workspace = Workspace::new(&tailnet_settings());
    tailnet_status(&workspace, "Running", "workspace1.tail0example.ts.net.");
    // A network of the relay's name that is not internal is not the keeper's own: it is made again.
    fs::create_dir_all(workspace.dir.join("docker/networks/automagik-relay")).expect("a network");
    workspace.start();
    says(
        &workspace,
        "a Docker network named automagik-relay is there and is not internal: it is removed and made again",
    );
    says(&workspace, "the relay to the gate is started");
    let calls = workspace.read("docker/calls.log");
    assert!(
        calls.find("network rm automagik-relay\n").expect("removed")
            < calls
                .find("network create --internal automagik-relay\n")
                .expect("made again")
    );
    assert!(
        workspace
            .dir
            .join("docker/networks/automagik-relay/internal")
            .exists()
    );
    let node = workspace.dir.join("docker/containers/automagik-tailnet");
    let plant = |mode: &str| {
        fs::create_dir_all(&node).expect("a node left from elsewhere");
        fs::write(node.join("netmode"), format!("{mode}\n")).expect("its network");
        fs::write(node.join("running"), "").expect("running");
    };
    // One on the machine's own network, found before any key is there: removed.
    plant("host");
    says(
        &workspace,
        "the tailnet node is not in a network namespace of its own (host), where every loopback port it shares would be open to the tailnet: it is removed",
    );
    wait_for(&workspace, "its removal", || !node.exists());

    // One in the server's namespace that Docker does not let go of, with its key there, logged in and under the
    // right name: everything that would make a node serving. It is said to be NOT serving, for as long as it is
    // there, and no node is started beside it.
    fs::write(workspace.dir.join("docker/fail-rm-automagik-tailnet"), "").expect("the failure");
    plant("container:automagik-server");
    workspace.secret_named("TAILSCALE_AUTHKEY", AUTHKEY);
    says(
        &workspace,
        "the tailnet node is not in a network namespace of its own (container:automagik-server)",
    );
    says(
        &workspace,
        "the tailnet node is NOT in a network namespace of its own, so it is not serving: it is removed and started again",
    );
    std::thread::sleep(Duration::from_millis(600));
    assert!(!workspace.output().contains("serves"));
    assert!(node.exists());
    assert!(
        workspace
            .runs("automagik-tailnet")
            .iter()
            .all(|line| line.contains(" --network bridge "))
    );

    // Docker lets go: the node is removed and started in a namespace of its own, and only that one serves.
    fs::remove_file(workspace.dir.join("docker/fail-rm-automagik-tailnet")).expect("mended");
    says(
        &workspace,
        "the tailnet node is logged in and serves https://workspace1.tail0example.ts.net",
    );
    assert_eq!(
        fs::read_to_string(node.join("netmode"))
            .expect("the new node")
            .trim(),
        "bridge"
    );

    // The relay ends: the node is logged in, and is not said to serve while its one way to the gate is down.
    workspace.end("automagik-relay", 1);
    says(
        &workspace,
        "the relay to the gate stopped (exit code 1); it is started again after a pause",
    );
    says(
        &workspace,
        "the tailnet node is logged in as workspace1.tail0example.ts.net, and the relay to the gate is not running",
    );
    wait_for(&workspace, "the second relay", || {
        workspace.runs("automagik-relay").len() == 2
    });
    assert_eq!(workspace.stop(), Some(0));
}

/// With the member runner on, the server gets DSH's workspace and the runner's socket folder, each at its own path on
/// the machine and in the container, by --mount: a folder that is missing stops the start, in words, and is never made
/// by Docker. With it off, the server gets neither.
#[test]
fn with_the_member_runner_the_server_gets_the_workspace_and_the_socket_folder_at_their_own_paths() {
    let mut value = settings(URL);
    value["memberRunner"] = json!(true);
    let mut workspace = Workspace::new(&value);
    let (data, folder, sockets) = (
        workspace.dir.join("data"),
        workspace.dir.join("workspace"),
        workspace.dir.join("runner-sockets"),
    );
    fs::create_dir_all(&folder).expect("the workspace");
    workspace.start();
    says(
        &workspace,
        "the server did not start: docker: Error response from daemon: invalid mount config for type \"bind\": bind source path does not exist: ",
    );
    assert!(!sockets.exists(), "Docker made no folder in its place");
    fs::create_dir_all(&sockets).expect("the socket folder");
    says(&workspace, "the server is started from");
    let runs = workspace.runs("automagik-server");
    assert_eq!(
        runs.last().expect("a run"),
        &format!(
            "run -d --name automagik-server --pull never --restart no -v {data}:/data --mount type=bind,source={folder},target={folder} --mount type=bind,source={sockets},target={sockets} {} {SERVER_IMAGE}",
            server_environment(),
            data = data.display(),
            folder = folder.display(),
            sockets = sockets.display(),
        )
    );
    assert_eq!(workspace.stop(), Some(0));

    let mut off = Workspace::new(&settings(URL));
    off.start();
    says(&off, "the server is started from");
    assert!(!off.runs("automagik-server")[0].contains("--mount"));
    assert_eq!(off.stop(), Some(0));
}

/// The runner's file is pinned by URL and sha256, and the pair the template ships is a placeholder until Automagik
/// releases the runner: a first boot with the runner on says so and changes nothing of the machine's users.
#[test]
fn before_automagiks_release_the_first_boot_refuses_the_member_runner_and_changes_no_user() {
    let mut value = settings(URL);
    value["memberRunner"] = json!(true);
    let workspace = Workspace::new(&value);
    for tool in [
        "newuidmap",
        "newgidmap",
        "unshare",
        "setpriv",
        "getent",
        "useradd",
        "usermod",
        "systemd-tmpfiles",
        "tar",
        "sed",
    ] {
        workspace.stand_in(tool, 0);
    }
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(
        console.contains("first boot failed: the member runner could not be set up: Automagik has not released the member runner yet: this template's runner URL is a placeholder"),
        "{console}"
    );
    assert!(
        workspace
            .read("apt-get.log")
            .contains("install -y -q --no-install-recommends uidmap")
    );
    for tool in ["getent", "useradd", "usermod", "systemd-tmpfiles", "sed"] {
        assert_eq!(workspace.read(&format!("{tool}.log")), "", "{tool} ran");
    }
    assert!(!workspace.dir.join("installed").exists());
    assert!(!workspace.dir.join("runner.service").exists());
}

/// A server that Docker starts again in place (`docker restart`) has a new network namespace, and the gate stays in the
/// old one: healthy on its own loopback and reaching nothing. The keeper finds it by the namespaces themselves, not
/// by each part's own health, and starts the gate again beside the server, which it leaves as it is.
#[test]
fn a_gate_left_in_the_namespace_of_a_server_restarted_in_place_is_started_again_beside_it() {
    let mut workspace = Workspace::new(&settings(URL));
    workspace.start();
    wait_for(&workspace, "the gate", || {
        workspace.started("automagik-gate", 1)
    });
    says(&workspace, "status: the server is healthy");
    let restarted = Command::new(workspace.dir.join("bin/docker"))
        .args(["restart", "automagik-server"])
        .env("FAKE_DOCKER_DIR", workspace.dir.join("docker"))
        .output()
        .expect("docker restart");
    assert!(restarted.status.success());
    says(
        &workspace,
        "automagik-gate is not in the server's network namespace: the server was started again beside it, so it reaches nothing",
    );
    wait_for(&workspace, "the gate again", || {
        workspace.started("automagik-gate", 2)
    });
    assert_eq!(
        workspace.runs("automagik-server").len(),
        1,
        "the server is left as it is"
    );
    let netns = |name: &str| workspace.read(&format!("docker/containers/{name}/netns"));
    assert_eq!(netns("automagik-gate"), netns("automagik-server"));
    assert!(!netns("automagik-server").is_empty());
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_port_in_the_public_origin_is_taken_when_it_is_not_443() {
    let mut workspace = Workspace::new(&settings("https://team.example.org:8443"));
    workspace.start();
    says(&workspace, "the gate is healthy (HTTP 401");
    assert!(
        workspace.runs("automagik-gate")[0]
            .contains("-e AUTOMAGIK_GATE_ORIGIN=https://team.example.org:8443 ")
    );
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_docker_that_does_not_answer_leaves_every_running_container_alone() {
    let mut workspace = Workspace::new(&settings_with_access(URL));
    workspace.secret(TOKEN);
    workspace.start();
    says(&workspace, "the tunnel is started from");
    says(&workspace, "the gate is healthy (HTTP 401");
    let before = workspace.read("docker/calls.log");
    let acted = |calls: &str| {
        calls
            .lines()
            .filter(|line| line.starts_with("run ") || line.starts_with("rm "))
            .count()
    };
    // The daemon stops answering for a while: that is said, and nothing is removed or started.
    fs::write(workspace.dir.join("docker/fail-inspect"), "").expect("the failure");
    says(
        &workspace,
        "status: Docker did not answer about the server; Docker did not answer about the gate; Docker did not answer about the tunnel",
    );
    std::thread::sleep(Duration::from_millis(600));
    fs::remove_file(workspace.dir.join("docker/fail-inspect")).expect("mended");
    wait_for(&workspace, "the healthy status again", || {
        workspace
            .output()
            .rsplit("Docker did not answer about the server")
            .next()
            .is_some_and(|after| after.contains("status: the server is healthy"))
    });
    assert_eq!(acted(&workspace.read("docker/calls.log")), acted(&before));
    for name in ["automagik-server", "automagik-gate", "automagik-tunnel"] {
        assert!(
            workspace
                .dir
                .join(format!("docker/containers/{name}/running"))
                .exists(),
            "{name}"
        );
        assert_eq!(workspace.runs(name).len(), 1, "{name}");
    }
    assert!(!workspace.output().contains("stopped (exit code"));
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_warning_beside_a_good_answer_from_docker_is_not_a_failure() {
    // Docker prints a warning on its standard error and answers all the same: the containers are seen as they
    // are, and all three start.
    let mut workspace = Workspace::new(&settings_with_access(URL));
    fs::write(workspace.dir.join("docker/warn-inspect"), "").expect("the warning");
    workspace.secret(TOKEN);
    workspace.start();
    says(&workspace, "the tunnel is started from");
    says(
        &workspace,
        "status: the server is healthy (HTTP 401 on its loopback port 3081); the gate is healthy (HTTP 401 on its loopback port 3082); the tunnel is running",
    );
    assert!(!workspace.output().contains("Docker did not answer"));
    for name in ["automagik-server", "automagik-gate", "automagik-tunnel"] {
        assert_eq!(workspace.runs(name).len(), 1, "{name}");
    }
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn a_keeper_that_cannot_start_stays_up_and_says_why() {
    // A command the first boot should have installed is missing: the keeper says so at intervals and does not
    // exit, so systemd is not starting it over and over; when the command is there, it goes on.
    let mut workspace = Workspace::new(&settings(URL));
    let jq = workspace.dir.join("bin/jq");
    let aside = workspace.dir.join("jq.aside");
    fs::rename(&jq, &aside).expect("no jq");
    workspace.start();
    let words = "workspace team1 does not start: these commands are missing on this machine: jq.";
    wait_for(&workspace, "the reason, said twice", || {
        workspace.output().matches(words).count() >= 2
    });
    assert!(
        workspace
            .child
            .as_mut()
            .expect("the keeper")
            .try_wait()
            .expect("its status")
            .is_none(),
        "the keeper exited"
    );
    assert_eq!(workspace.read("docker/calls.log"), "");
    fs::rename(&aside, &jq).expect("jq again");
    says(&workspace, "the server is healthy (HTTP 401");
    assert_eq!(workspace.stop(), Some(0));
}

#[test]
fn the_first_boot_installs_what_it_names_and_speaks_on_the_console() {
    let workspace = Workspace::new(&settings_with_access(URL));
    let output = workspace.command(None).output().expect("the first boot");
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{said}");
    // Debian 13 ships the docker command as its own package, which the daemon's package only recommends. Docker
    // Compose is not needed: the keeper starts the containers itself.
    assert_eq!(
        workspace.read("apt-get.log"),
        "update -q\ninstall -y -q --no-install-recommends docker.io docker-cli jq ca-certificates coreutils curl git util-linux findutils\n"
    );
    // The provenance verifier: Sigstore's release for this machine's architecture, over https only, kept at its
    // place once its sha256 is the one fixed (here the stand-in's).
    let arch = cosign_arch();
    assert_eq!(
        workspace.read("curl.log"),
        format!(
            "-fsSL --proto =https --connect-timeout 30 --max-time 600 -o {}.part https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-{arch}\n",
            workspace.dir.join("verifier/cosign").display()
        )
    );
    assert_eq!(workspace.read("verifier/cosign"), fake_cosign());
    assert!(!workspace.dir.join("verifier/cosign.part").exists());
    // The keeper is this script, installed, and a service that speaks on the console.
    assert_eq!(
        fs::read(workspace.dir.join("installed")).expect("installed"),
        fs::read(script()).expect("the script")
    );
    let unit = workspace.read("unit.service");
    assert!(unit.contains(&format!(
        "ExecStart={} run\n",
        workspace.dir.join("installed").display()
    )));
    assert!(unit.contains("Requires=docker.service\n") && unit.contains("Restart=always\n"));
    assert!(unit.contains("StandardOutput=journal+console\nStandardError=journal+console\n"));
    assert_eq!(
        workspace.read("systemctl.log"),
        "daemon-reload\nrestart docker\nenable --now arca-automagik-workspace.service\n"
    );
    assert!(
        workspace
            .read("docker-etc/daemon.json")
            .contains("\"max-size\": \"20m\"")
    );
    assert!(workspace.dir.join("data").is_dir() && workspace.dir.join("gate").is_dir());
    // What it says is on the console too, where service_logs reads. Settings that can be used are not remarked on.
    let console = workspace.read("console.log");
    for words in [
        "arca-automagik-workspace: first boot: installing docker.io docker-cli",
        "arca-automagik-workspace: first boot: installing the provenance verifier, cosign-linux-",
        "arca-automagik-workspace: first boot done: the keeper is installed and started",
    ] {
        assert!(console.contains(words) && said.contains(words), "{words}");
    }
    assert!(!console.contains("cannot be used"));
    // Nothing was started by the first boot itself.
    assert_eq!(workspace.read("docker/calls.log"), "");
}

#[test]
fn a_first_boot_that_fails_says_on_the_console_what_is_missing_or_did_not_start() {
    // The install ends well and the docker command is not there: the Debian 13 case.
    let workspace = Workspace::new(&settings(URL));
    fs::remove_file(workspace.dir.join("bin/docker")).expect("no docker");
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(
        console.contains(
            "first boot failed: these commands are missing after the install: docker. The packages asked for were: docker.io docker-cli jq ca-certificates coreutils curl git util-linux findutils."
        ),
        "{console}"
    );
    assert!(console.contains("The machine has no workspace"));
    assert!(
        !workspace.dir.join("installed").exists() && !workspace.dir.join("unit.service").exists()
    );

    // The package manager fails every time: each try is said, then what is missing.
    let workspace = Workspace::new(&settings(URL));
    workspace.stand_in("apt-get", 100);
    fs::remove_file(workspace.dir.join("bin/jq")).expect("no jq");
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(console.contains("the packages could not be installed (try 6 of 6)"));
    assert!(console.contains("these commands are missing after the install: jq."));

    // Docker's service does not start: said, with where to look.
    let workspace = Workspace::new(&settings(URL));
    workspace.stand_in("systemctl", 1);
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(
        console.contains(
            "first boot failed: Docker or the keeper's service did not start. Inside the machine, 'systemctl status docker arca-automagik-workspace' says why."
        ),
        "{console}"
    );
    assert!(!console.contains("first boot done"));

    // The verifier that arrives is not the one the script fixes: said, with both sums, and nothing is kept.
    let arch = cosign_arch();
    let workspace = Workspace::new(&settings(URL));
    fs::remove_file(workspace.dir.join("verifier/cosign")).expect("none yet");
    fs::write(workspace.dir.join("cosign-release"), "not cosign\n").expect("another file");
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(
        console.contains(&format!(
            "first boot failed: the provenance verifier from https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-{arch} is not the one this script fixes (sha256 {}, where {} was expected). The machine has no workspace",
            sha256_hex(b"not cosign\n"),
            sha256_hex(fake_cosign().as_bytes())
        )),
        "{console}"
    );
    assert!(!workspace.dir.join("verifier/cosign").exists());
    assert!(!workspace.dir.join("verifier/cosign.part").exists());
    assert!(!workspace.dir.join("installed").exists());

    // It cannot be downloaded: each try is said, then the failure.
    let workspace = Workspace::new(&settings(URL));
    fs::write(workspace.dir.join("curl-fail"), "").expect("no network");
    let output = workspace.command(None).output().expect("the first boot");
    assert_eq!(output.status.code(), Some(1));
    let console = workspace.read("console.log");
    assert!(console.contains(
        "the provenance verifier could not be downloaded from github.com and release-assets.githubusercontent.com within 600 seconds (try 6 of 6)"
    ));
    assert!(
        console.contains(&format!(
            "first boot failed: the provenance verifier could not be downloaded from https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-linux-{} in 6 tries of at most 600 seconds each: the machine needs https to github.com and release-assets.githubusercontent.com. The machine has no workspace; service_remove it and create it again once it can reach github.com and release-assets.githubusercontent.com",
            cosign_arch()
        )),
        "{console}"
    );
    assert!(!workspace.dir.join("verifier/cosign.part").exists());
    assert!(!workspace.dir.join("installed").exists());
}

fn git_at(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(which("git"))
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[path = "../automagik_workspace/checkout.rs"]
mod checkout;

#[test]
fn the_shipped_automagik_workspace_create_pins_memory() {
    use arca::{config::NodeConfig, handlers::service_handlers, kernel::Kernel, service::Service};
    use arca_incus::{FakeIncus, FakeState};
    use arca_netproject::PROJECT;
    use arca_providers::incus::{Family, IncusProvider};
    use arca_reconcile::PluginSet;
    use std::sync::{Arc, Mutex};

    for bridged in [false, true] {
        let scratch = common::Scratch::new("ws");
        let fake = FakeIncus::start(
            &scratch.dir,
            FakeState {
                server: json!({}),
                projects: vec![],
                instances: vec![],
                networks: vec![],
                pools: vec![],
            },
        )
        .unwrap();
        fake.add_profile(
            "default",
            json!({"name":"default","config":{},"devices":{
                "root":{"type":"disk","pool":"pool1","path":"/"}
            }}),
        );
        let limits = json!({"virtualMachines":4,"cpu":8,"memory":"16GiB","disk":"80GiB"});
        let mut kernel_config = json!({"projects":[PROJECT],"droiddProjects":["other"]});
        if bridged {
            kernel_config["bridged"] = json!({"bridges":["br0"],"pool":"vmpool","limits":limits});
        } else {
            kernel_config["serviceCidr"] = json!("192.0.2.0/24");
            kernel_config["vmLimits"] = limits;
        }
        let cfg: NodeConfig = serde_json::from_value(json!({
            "stateDir":scratch.dir,"incus":{"socket":fake.socket()},
            "listen":{"unix":scratch.path("arca.sock")},
            "tokens":{"hashDir":scratch.path("tokens")},"kernel":kernel_config
        }))
        .unwrap();
        arca::config::check(&cfg).unwrap();
        let mut plugins = PluginSet::new();
        plugins.add::<arca_netproject::NetProject>().unwrap();
        plugins.add::<arca_netproject::BridgedProject>().unwrap();
        plugins.add::<Service>().unwrap();
        let socket = fake.socket().to_path_buf();
        let secrets = scratch.path("secrets");
        let key = common::SkKey::from_seed(9);
        let kernel = Arc::new(Mutex::new(
            Kernel::open(
                &scratch.dir,
                common::node_key_at(&scratch.dir),
                plugins,
                common::verifier_for(&scratch, &[&key], "service"),
                common::HOST.into(),
                None,
                move |retained| {
                    Ok(Box::new(
                        IncusProvider::new(
                            socket,
                            Family {
                                projects: vec![PROJECT.into()],
                                scratch: false,
                                droidd_projects: vec!["other".into()],
                                reserved_cidrs: vec![],
                            },
                            secrets,
                            retained,
                        )
                        .unwrap(),
                    ))
                },
                common::NOW,
            )
            .unwrap(),
        ));
        let templates = scratch.path("templates");
        fs::create_dir(&templates).unwrap();
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
        for name in ["automagik-workspace.json", "automagik-workspace.sh"] {
            fs::copy(shipped.join(name), templates.join(name)).unwrap();
        }
        let handlers = service_handlers(kernel, Arc::new(|| common::NOW), Arc::new(cfg));
        let create = &handlers
            .iter()
            .find(|(verb, _)| *verb == "service_create")
            .unwrap()
            .1;
        create.call(json!({"name":"ws1","template":"automagik-workspace",
            "settings":{"publicUrl":"https://workspace.example.org","repoUrl":"https://github.com/example/project"}}),
            &common::caller(arca_api::Scope::Doctor)).expect("the workspace is created stopped");
        let instance =
            common::get(&fake, &format!("/1.0/instances/ws1?project={PROJECT}")).unwrap();
        assert_eq!(instance["config"]["limits.memory.hotplug"], "false");
        let request: Value = fake
            .service_requests()
            .into_iter()
            .find(|request| request.method == "POST" && request.path.starts_with("/1.0/instances?"))
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .unwrap();
        assert_eq!(request["config"]["limits.memory.hotplug"], "false");
    }
}
