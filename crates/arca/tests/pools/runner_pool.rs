//! The runner pool's controller (`templates/github-runner-pool.sh run`) against a fake GitHub API and a fake `docker`.
//!
//! The controller is the shipped script, unchanged: only what it reaches outside itself is replaced. GitHub is a small
//! HTTP server in this file that checks every credential it is given. `docker` and `systemctl` are scripts on the
//! controller's `PATH` (`tests/runner_pool/fake-docker.sh` plays a runner: it takes one job with the just-in-time
//! configuration it was started with, and exits). `curl` is the real one behind a wrapper that records its arguments.
//! Paths, pauses and the machine's memory come from the environment.
//!
//! The controller's `PATH` holds those stand-ins and the programs the script declares in `POOL_PROGRAMS`, and nothing
//! else. A program the script starts without declaring it is therefore not found, bash reports it to a function this
//! test hands it, and `Pool::stop` fails on the report. The first boot checks that same list after it has installed
//! its packages, so a program the controller needs cannot go unchecked. What no test here can prove is that the
//! packages of `POOL_PACKAGES` bring those programs on a real Debian: the first boot's own check says so on the machine.
//!
//! So this proves the controller's own logic: registration, one job per runner, replacement, admission by memory, the
//! cap, cleanup, and that no credential reaches any output or any command line. It does not prove Docker, a real
//! runner, cgroup accounting or GitHub itself; `docs/OPERATING.md` lists what stays unproven.
//!
//! The test needs `bash`, `curl`, `jq`, `openssl` and `flock` on the machine that runs it. Every credential is made here.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

const ORG: &str = "example-org";
const CLIENT_ID: &str = "Iv23lisyntheticclient";
const PAT: &str = "github_pat_synthetic0123456789abcdefghijklmnop";
const RUNNER_IMAGE: &str = "registry.example/runner@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DOCKER_IMAGE: &str =
    "registry.example/dind@sha256:2222222222222222222222222222222222222222222222222222222222222222";
const GIB: u64 = 1 << 30;
/// The local name of the image every runner of a test pool starts from: the runner image with its packages added,
/// built on the machine, named for the pool's id. What follows the colon is a digest of the recipe.
const RUNNER_TAG: &str = "arca-runner-pool-abcd1234:";
static SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------------------------------------------------
// The fake GitHub
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Runner {
    id: u64,
    name: String,
    labels: Vec<String>,
    jit: String,
    status: &'static str,
    /// How many jobs this registration was handed. A just-in-time runner takes one.
    jobs: usize,
    done: bool,
    deleted: bool,
    connected: bool,
    /// Whether this runner has updated itself, when GitHub asks runners to.
    updated: bool,
    /// Whether it was registered with a registration token by config.sh, not --ephemeral: it takes job after job.
    persistent: bool,
}

#[derive(Clone, Debug)]
struct Group {
    id: u64,
    name: &'static str,
    default: bool,
    visibility: &'static str,
    public: bool,
}

#[derive(Clone, Debug)]
struct Job {
    labels: Vec<String>,
    name: String,
    seconds: f64,
}

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    authorization: String,
    body: String,
    /// When the request came.
    at: Instant,
}

#[derive(Default)]
struct State {
    /// The scope the controller must address: `/orgs/<org>` or `/repos/<owner>/<repo>`.
    scope: String,
    /// The App's public key, when the App is how the pool signs in.
    public_key: Option<PathBuf>,
    /// The tokens the API takes: the fine-grained token, and every installation token minted.
    tokens: Vec<String>,
    minted: Vec<String>,
    jwts: Vec<String>,
    runners: Vec<Runner>,
    queue: VecDeque<Job>,
    seen: Vec<Seen>,
    next_id: u64,
    /// The most runners that were connected and not finished at one moment.
    live_max: usize,
    finished: Vec<String>,
    /// The organisation's runner groups.
    groups: Vec<Group>,
    /// Whether GitHub tells each runner to update itself before it gives it a job, as it does for a runner older than
    /// the newest release.
    update_required: bool,
    /// How long an installation token is taken, when not for ever. GitHub's last an hour.
    token_life: Option<Duration>,
    minted_at: Vec<(String, Instant)>,
    /// Whether the repository a repository-level pool serves is public.
    repo_public: bool,
    /// Whether a runner group is answered without its `default` field, as no real GitHub does.
    group_without_default: bool,
    /// The end of the path of the requests GitHub keeps without an answer, when it keeps any: a signal sent meanwhile
    /// finds the controller's curl running. `held` counts the requests that came to wait, `passed` the ones let go.
    hold: Option<&'static str>,
    /// Whether every request to take a runner off is kept the same way.
    hold_deletes: bool,
    /// What GitHub answers to every request to take a runner off, instead of doing it, while the test says so: a
    /// status GitHub can answer when it is not well (500), does not take the credential (401, 403), or does not find
    /// what the request names (404: the real service does not answer that for a runner that is gone). 0 is no
    /// answer at all: the connection is closed.
    delete_answer: Option<u16>,
    /// Whether the next such request is carried out all the same: GitHub takes the runner off and its answer is lost.
    /// Once.
    delete_acts: bool,
    /// Requests to take a runner off are answered with a body shorter than the answer says.
    cut_delete_answers: bool,
    /// Whether a runner is registered without its id in the answer, as no real GitHub does.
    register_without_id: bool,
    /// The registration token an organisation owner made, which config.sh registers persistent runners with.
    registration_token: Option<String>,
    /// What every config.sh sent when it registered a runner, whether GitHub took it or not.
    registered: Vec<Value>,
    held: usize,
    passed: usize,
    /// A request was kept so long that it was answered without the test's word: the test was too slow, not the pool.
    hold_ran_out: bool,
}

struct Github {
    state: Arc<Mutex<State>>,
    url: String,
    scratch: PathBuf,
}

impl Github {
    fn start(scratch: &Path, scope: &str) -> Github {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let url = format!("http://{}", listener.local_addr().expect("the address"));
        let state = Arc::new(Mutex::new(State {
            scope: scope.to_string(),
            next_id: 100,
            groups: vec![
                Group {
                    id: 1,
                    name: "Default",
                    default: true,
                    visibility: "all",
                    public: false,
                },
                Group {
                    id: 7,
                    name: "arca pool",
                    default: false,
                    visibility: "selected",
                    public: false,
                },
            ],
            ..State::default()
        }));
        let shared = Arc::clone(&state);
        let dir = scratch.to_path_buf();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = Arc::clone(&shared);
                let dir = dir.clone();
                std::thread::spawn(move || serve(stream, &shared, &dir));
            }
        });
        Github {
            state,
            url,
            scratch: scratch.to_path_buf(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("the fake GitHub")
    }

    fn queue(&self, labels: &[&str], name: &str, seconds: f64) {
        self.state().queue.push_back(Job {
            labels: labels.iter().map(|label| label.to_string()).collect(),
            name: name.to_string(),
            seconds,
        });
    }

    /// How many requests have come to wait for the test's word.
    fn held(&self) -> usize {
        self.state().held
    }

    /// Lets every request that waits now have its answer; the ones that come later wait again.
    fn let_go(&self) {
        let mut state = self.state();
        state.passed = state.held;
    }

    /// Keeps no request any longer.
    fn release(&self) {
        let mut state = self.state();
        assert!(
            !state.hold_ran_out,
            "a request was held for {HOLD_SECONDS} seconds before the test went on: this test was too slow, the pool \
             was not"
        );
        state.hold = None;
        state.hold_deletes = false;
    }

    /// The requests to take a runner off that have come.
    fn deletes(&self) -> Vec<Seen> {
        self.state()
            .seen
            .iter()
            .filter(|seen| seen.method == "DELETE")
            .cloned()
            .collect()
    }

    /// The runners that are registered, connected and still waiting for or running their job.
    fn live(&self) -> Vec<Runner> {
        self.state()
            .runners
            .iter()
            .filter(|runner| runner.connected && !runner.done && !runner.deleted)
            .cloned()
            .collect()
    }

    fn registrations(&self) -> Vec<Seen> {
        self.state()
            .seen
            .iter()
            .filter(|seen| seen.path.ends_with("/actions/runners/generate-jitconfig"))
            .cloned()
            .collect()
    }

    /// The App's key pair, made for this test alone. Returns the private key in PEM form.
    fn app_key(&self) -> String {
        let key = self.scratch.join("app-key.pem");
        let public = self.scratch.join("app-key.pub");
        run_ok(
            Command::new("openssl")
                .args(["genrsa", "-out"])
                .arg(&key)
                .arg("2048"),
        );
        run_ok(
            Command::new("openssl")
                .args(["rsa", "-in"])
                .arg(&key)
                .args(["-pubout", "-out"])
                .arg(&public),
        );
        self.state().public_key = Some(public);
        fs::read_to_string(&key).expect("the key")
    }
}

/// The seconds a helper program is given, and the seconds the whole file is given. No wait in this file is without a
/// bound: a test that hangs holds a runner of the pool until somebody cancels the job.
const HELPER_SECONDS: u64 = 60;
const FILE_SECONDS: u64 = 600;

/// The seconds a controller is given to stop after SIGTERM. It is a bound and no judgement of speed: the controller
/// ends the pass it is in before it reads the signal, and a pass starts many programs, so on a loaded machine a stop
/// that is in order took longer than the twenty seconds this once was. A controller that never stops still fails here.
const STOP_SECONDS: u64 = 120;

/// The seconds a killed controller is given to be gone, and an ended helper's output to end. Bounds as well: each
/// was ten seconds.
const GONE_SECONDS: u64 = 60;

/// The controllers that are running, by process id, so the bound on the whole file can end them.
static CONTROLLERS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// Runs a helper program to its end and returns what it wrote, or says why not once `seconds` have passed.
fn try_finish(command: &mut Command, seconds: u64) -> Result<Output, String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("did not start: {error}"))?;
    let (sender, receiver) = mpsc::channel();
    let mut stdout = child.stdout.take().expect("the output");
    let mut stderr = child.stderr.take().expect("the errors");
    let errors = sender.clone();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        let _ = sender.send((true, bytes));
    });
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        let _ = errors.send((false, bytes));
    });
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => return Err(format!("could not be waited for: {error}")),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.try_wait();
            return Err(format!("did not end within {seconds} seconds"));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let mut output = Output {
        status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    for _ in 0..2 {
        match receiver.recv_timeout(Duration::from_secs(GONE_SECONDS)) {
            Ok((true, bytes)) => output.stdout = bytes,
            Ok((false, bytes)) => output.stderr = bytes,
            Err(_) => {
                return Err(
                    "ended, and its output did not: something it started still holds it"
                        .to_string(),
                );
            }
        }
    }
    Ok(output)
}

/// Runs a helper program to its end, or fails the test with `what` and the reason.
fn finish(command: &mut Command, what: &str) -> Output {
    try_finish(command, HELPER_SECONDS).unwrap_or_else(|why| panic!("{what} {why}"))
}

fn run_ok(command: &mut Command) {
    let output = finish(command, &format!("{command:?}"));
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Sends a signal to a process or, with a negative number, to a whole process group. bash's own `kill` does it and
/// not the `kill` program. That program, from procps-ng up to 4.0.4, reads only the first digit of a negative number
/// that follows a signal option: it signals some other group, or, for a number that begins with 1, every process of
/// the user. Upstream fixed it in 4.0.5. Ubuntu 24.04, which the pool's job image is, carries it (4.0.4-4ubuntu3), and
/// so does Debian 12 (4.0.2); Debian 13, which the pool's own machine is, does not (4.0.4-9 has the fix).
/// It is bash and not `sh`: dash's `kill -KILL -- -<group>` refuses the `--` and signals nothing.
fn signal(name: &str, target: i64) -> bool {
    try_finish(
        Command::new("bash")
            .arg("-c")
            .arg(format!("kill -{name} -- {target}")),
        HELPER_SECONDS,
    )
    .is_ok_and(|output| output.status.success())
}

/// Whether a controller still holds its stop line open: whether the one program it holds the line through, a `sleep`
/// that is the controller's own child, is still running. The controller's work is a child of it too, and starts no
/// `sleep` of its own: its pauses are reads of the line.
fn holds_the_stop_line(controller: u32) -> bool {
    let parent = controller.to_string();
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            // "pid (name) state parent ...": the name may hold anything, so the fields are read from its end.
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                return false;
            };
            let Some((head, rest)) = stat.rsplit_once(") ") else {
                return false;
            };
            let name = head.split_once('(').map_or("", |(_, name)| name);
            let mut fields = rest.split(' ');
            let state = fields.next();
            // One that has ended and is not yet collected has let go already.
            name == "sleep" && state != Some("Z") && fields.next() == Some(parent.as_str())
        })
}

/// Ends a controller with everything in its process group, and waits for it, but not for ever.
fn end_controller(child: &mut Child) {
    let id = child.id();
    signal("KILL", -i64::from(id));
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(GONE_SECONDS);
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() >= deadline {
            eprintln!(
                "the controller {id} was still there {GONE_SECONDS} seconds after it was killed; it is left behind"
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    CONTROLLERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|pid| *pid != id);
}

/// The bound on the whole file. Every wait below has its own bound and its own words; this one is for a wait nobody
/// thought of. It ends the controllers that are running and then the test program, and says so.
fn bound_the_file() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(FILE_SECONDS));
            eprintln!(
                "the runner pool tests were still running after {FILE_SECONDS} seconds: a wait in \
                 crates/arca/tests/pools/runner_pool.rs has no bound. Ending the controllers and the tests"
            );
            let running = CONTROLLERS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            for pid in running {
                signal("KILL", -i64::from(pid));
            }
            std::process::exit(1);
        });
    });
}

fn serve(mut stream: TcpStream, state: &Mutex<State>, scratch: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut request = lines.next().unwrap_or("").split(' ');
    let method = request.next().unwrap_or("").to_string();
    let path = request.next().unwrap_or("").to_string();
    let mut authorization = String::new();
    let mut length = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            match name.to_ascii_lowercase().as_str() {
                "authorization" => authorization = value.trim().to_string(),
                "content-length" => length = value.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    let mut body = buffer[head_end..].to_vec();
    while body.len() < length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
        }
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    hold(state, &method, &path);
    let (code, answer) = answer(state, scratch, &method, &path, &authorization, &body);
    if code == 0 {
        // No answer at all: the connection is closed, and the controller's curl has nothing to read.
        return;
    }
    let text = answer.map(|value| value.to_string()).unwrap_or_default();
    // An answer cut off: its body is shorter than it says, and the connection closes (curl's exit 18).
    let cut = method == "DELETE" && state.lock().expect("state").cut_delete_answers;
    let _ = write!(
        stream,
        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len() + if cut { 100 } else { 0 }
    );
}

/// The seconds a request is kept at most: less than the thirty the controller's curl gives an answer.
const HOLD_SECONDS: u64 = 25;

/// Keeps a request the test wants kept until the test lets it go, and not for ever.
fn hold(state: &Mutex<State>, method: &str, path: &str) {
    let deadline = Instant::now() + Duration::from_secs(HOLD_SECONDS);
    let mut place = None;
    loop {
        {
            let mut state = state.lock().expect("state");
            if !state.hold.is_some_and(|end| path.ends_with(end))
                && !(state.hold_deletes && method == "DELETE")
            {
                return;
            }
            if place.is_none() {
                state.held += 1;
                place = Some(state.held);
            }
            if place.is_some_and(|place| place <= state.passed) {
                return;
            }
            if Instant::now() >= deadline {
                state.hold_ran_out = true;
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn message(code: u16, text: &str) -> (u16, Option<Value>) {
    (code, Some(json!({ "message": text })))
}

/// Whether `jwt` is one the App's key signed, for the App's client ID, for at most ten minutes.
fn jwt_ok(state: &Mutex<State>, scratch: &Path, jwt: &str) -> bool {
    let Some(public) = state.lock().expect("state").public_key.clone() else {
        return false;
    };
    let parts: Vec<&str> = jwt.split('.').collect();
    let [head, claims, signature] = parts.as_slice() else {
        return false;
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).ok();
    let (Some(head_bytes), Some(claims_bytes), Some(signature_bytes)) =
        (decode(head), decode(claims), decode(signature))
    else {
        return false;
    };
    let head_json: Value = serde_json::from_slice(&head_bytes).unwrap_or(Value::Null);
    let claims_json: Value = serde_json::from_slice(&claims_bytes).unwrap_or(Value::Null);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock")
        .as_secs() as i64;
    let (iat, exp) = (
        claims_json["iat"].as_i64().unwrap_or(i64::MAX),
        claims_json["exp"].as_i64().unwrap_or(0),
    );
    if head_json["alg"] != "RS256"
        || claims_json["iss"] != CLIENT_ID
        || iat > now
        || exp <= now
        || exp - iat > 600
    {
        return false;
    }
    let id = SEQ.fetch_add(1, Ordering::SeqCst);
    let signed = scratch.join(format!("jwt-{id}.txt"));
    let signature_file = scratch.join(format!("jwt-{id}.sig"));
    fs::write(&signed, format!("{head}.{claims}")).expect("the signed text");
    fs::write(&signature_file, signature_bytes).expect("the signature");
    let verified = try_finish(
        Command::new("openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(&public)
            .arg("-signature")
            .arg(&signature_file)
            .arg(&signed),
        HELPER_SECONDS,
    )
    .is_ok_and(|output| output.status.success());
    let _ = fs::remove_file(signed);
    let _ = fs::remove_file(signature_file);
    verified
}

fn answer(
    state: &Mutex<State>,
    scratch: &Path,
    method: &str,
    path: &str,
    authorization: &str,
    body: &str,
) -> (u16, Option<Value>) {
    let bearer = authorization.strip_prefix("Bearer ").unwrap_or("");
    // config.sh, which registers a runner with a registration token: GitHub's own registration service, not its API.
    // A runner of the same name is replaced (--replace).
    if path == "/_fake/register" {
        let mut state = state.lock().expect("state");
        let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        state.registered.push(request.clone());
        if state.registration_token.is_none()
            || request["token"].as_str() != state.registration_token.as_deref()
        {
            return message(404, "Not Found");
        }
        let name = request["name"].as_str().unwrap_or("").to_string();
        for runner in state
            .runners
            .iter_mut()
            .filter(|runner| runner.name == name)
        {
            runner.deleted = true;
        }
        state.next_id += 1;
        let id = state.next_id;
        let credential = format!("credential-synthetic-{id}-{}", "r".repeat(40));
        let labels = ["self-hosted", "linux", "x64"]
            .into_iter()
            .map(str::to_string)
            .chain(
                request["labels"]
                    .as_str()
                    .unwrap_or("")
                    .split(',')
                    .filter(|label| !label.is_empty())
                    .map(str::to_string),
            )
            .collect();
        state.runners.push(Runner {
            id,
            name,
            labels,
            jit: credential.clone(),
            status: "offline",
            jobs: 0,
            done: false,
            deleted: false,
            connected: false,
            updated: false,
            persistent: true,
        });
        return (200, Some(json!({ "credential": credential })));
    }
    // The runner's own side, which is not GitHub's API: a runner asks for its job with its configuration.
    if path == "/_fake/poll" || path == "/_fake/done" || path == "/_fake/updated" {
        let mut state = state.lock().expect("state");
        let Some(index) = state.runners.iter().position(|runner| runner.jit == body) else {
            return (200, Some(json!({ "gone": true })));
        };
        if path == "/_fake/done" {
            // A persistent runner goes on to its next job.
            state.runners[index].done = !state.runners[index].persistent;
            let name = state.runners[index].name.clone();
            state.finished.push(name);
            return (200, Some(json!({})));
        }
        if state.runners[index].deleted
            || (state.runners[index].jobs > 0 && !state.runners[index].persistent)
        {
            return (200, Some(json!({ "gone": true })));
        }
        state.runners[index].connected = true;
        state.runners[index].status = "online";
        let live = state
            .runners
            .iter()
            .filter(|runner| runner.connected && !runner.done && !runner.deleted)
            .count();
        state.live_max = state.live_max.max(live);
        if path == "/_fake/updated" {
            state.runners[index].updated = true;
            return (200, Some(json!({})));
        }
        if state.update_required && !state.runners[index].updated {
            return (200, Some(json!({ "update": true })));
        }
        let labels = state.runners[index].labels.clone();
        let Some(at) = state
            .queue
            .iter()
            .position(|job| job.labels.iter().all(|label| labels.contains(label)))
        else {
            return (200, Some(json!({ "wait": true })));
        };
        let job = state.queue.remove(at).expect("the job");
        state.runners[index].jobs += 1;
        return (
            200,
            Some(json!({ "job": job.name, "seconds": job.seconds, "result": "Succeeded" })),
        );
    }
    {
        let mut state = state.lock().expect("state");
        state.seen.push(Seen {
            method: method.to_string(),
            path: path.to_string(),
            authorization: authorization.to_string(),
            body: body.to_string(),
            at: Instant::now(),
        });
    }
    let scope = state.lock().expect("state").scope.clone();
    // The App's own endpoints take a JWT the App's key signed.
    if path == format!("{scope}/installation") || path == "/app/installations/4242/access_tokens" {
        if !jwt_ok(state, scratch, bearer) {
            return message(401, "A JSON web token could not be decoded");
        }
        let mut state = state.lock().expect("state");
        state.jwts.push(bearer.to_string());
        if method == "GET" {
            return (200, Some(json!({ "id": 4242 })));
        }
        let token = format!("ghs_synthetic{:020}", SEQ.fetch_add(1, Ordering::SeqCst));
        state.tokens.push(token.clone());
        state.minted.push(token.clone());
        state.minted_at.push((token.clone(), Instant::now()));
        return (
            201,
            Some(json!({ "token": token, "expires_at": "2099-01-01T00:00:00Z" })),
        );
    }
    let mut state = state.lock().expect("state");
    let expired = state.token_life.is_some_and(|life| {
        state
            .minted_at
            .iter()
            .any(|(token, at)| token == bearer && at.elapsed() > life)
    });
    if expired || !state.tokens.iter().any(|token| token == bearer) {
        return message(401, "Bad credentials");
    }
    // An organisation's runner groups. A repository has none.
    let groups = format!("{scope}/actions/runner-groups");
    let group_json = |group: &Group| {
        json!({ "id": group.id, "name": group.name, "default": group.default,
            "visibility": group.visibility, "allows_public_repositories": group.public })
    };
    if method == "GET" && scope.starts_with("/repos/") && path == scope {
        return (
            200,
            Some(
                json!({ "id": 5150, "full_name": &scope["/repos/".len()..], "private": !state.repo_public }),
            ),
        );
    }
    if method == "GET" && scope.starts_with("/orgs/") {
        if path.starts_with(&format!("{groups}?")) {
            let listed: Vec<Value> = state.groups.iter().map(group_json).collect();
            return (
                200,
                Some(json!({ "total_count": listed.len(), "runner_groups": listed })),
            );
        }
        if let Some(id) = path.strip_prefix(&format!("{groups}/")) {
            return match state.groups.iter().find(|group| group.id.to_string() == id) {
                Some(group) if state.group_without_default => {
                    (200, Some(json!({ "id": group.id, "name": group.name })))
                }
                Some(group) => (200, Some(group_json(group))),
                None => message(404, "Not Found"),
            };
        }
    }
    let runners = format!("{scope}/actions/runners");
    if method == "POST" && path == format!("{runners}/generate-jitconfig") {
        let Ok(request) = serde_json::from_str::<Value>(body) else {
            return message(422, "Invalid request");
        };
        let labels: Vec<String> = request["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|label| label.as_str().map(str::to_string))
            .collect();
        let name = request["name"].as_str().unwrap_or("").to_string();
        if name.is_empty()
            || labels.is_empty()
            || !(if scope.starts_with("/orgs/") {
                state
                    .groups
                    .iter()
                    .any(|group| request["runner_group_id"] == group.id)
            } else {
                request["runner_group_id"] == 1
            })
            || request["work_folder"] != "_work"
            || state
                .runners
                .iter()
                .any(|runner| runner.name == name && !runner.deleted)
        {
            return message(422, "Invalid request");
        }
        state.next_id += 1;
        let id = state.next_id;
        let jit = format!("jitconfig-synthetic-{id}-{}", "q".repeat(40));
        state.runners.push(Runner {
            id,
            name: name.clone(),
            labels,
            jit: jit.clone(),
            status: "offline",
            jobs: 0,
            done: false,
            deleted: false,
            connected: false,
            updated: false,
            persistent: false,
        });
        if state.register_without_id {
            return (
                201,
                Some(json!({ "runner": { "name": name }, "encoded_jit_config": jit })),
            );
        }
        return (
            201,
            Some(json!({ "runner": { "id": id, "name": name }, "encoded_jit_config": jit })),
        );
    }
    if method == "GET" && path.starts_with(&format!("{runners}?")) {
        let listed: Vec<Value> = state
            .runners
            .iter()
            .filter(|runner| !runner.deleted && !runner.done)
            .map(|runner| json!({ "id": runner.id, "name": runner.name, "status": runner.status, "busy": false }))
            .collect();
        return (
            200,
            Some(json!({ "total_count": listed.len(), "runners": listed })),
        );
    }
    if method == "DELETE"
        && let Some(id) = path
            .strip_prefix(&format!("{runners}/"))
            .and_then(|id| id.parse::<u64>().ok())
    {
        // What the real service was seen to answer: 422 for a runner that is running a job, and 204 for every
        // other id, whether it took the runner off with this request, had removed it before (a just-in-time runner
        // that has ended its one job, or one taken off already), or never had it. It does not answer 404 here.
        if state.delete_acts {
            state.delete_acts = false;
            state.delete_answer = None;
            if let Some(runner) = state.runners.iter_mut().find(|runner| runner.id == id) {
                runner.deleted = true;
            }
            return message(500, "Server Error");
        }
        return match state.delete_answer {
            Some(0) => (0, None),
            Some(404) => message(404, "Not Found"),
            Some(500) => message(500, "Server Error"),
            Some(401) => message(401, "Bad credentials"),
            Some(403) => message(403, "Resource not accessible by integration"),
            Some(other) => panic!("the fake GitHub has no such answer: {other}"),
            None => match state.runners.iter_mut().find(|runner| runner.id == id) {
                Some(runner) if runner.jobs > 0 && !runner.done => message(
                    422,
                    &format!(
                        "Bad request - Runner {} is currently running a job and cannot be deleted.",
                        runner.name
                    ),
                ),
                Some(runner) => {
                    // One that has ended its job is gone already: nothing is taken off.
                    if !runner.done {
                        runner.deleted = true;
                    }
                    (204, None)
                }
                None => (204, None),
            },
        };
    }
    message(404, "Not Found")
}

// ---------------------------------------------------------------------------------------------------------------------
// The pool under test
// ---------------------------------------------------------------------------------------------------------------------

struct Pool {
    dir: PathBuf,
    child: Option<Child>,
    /// More environment for the controller and the stand-ins, set before `start`.
    env: Vec<(&'static str, String)>,
}

/// The id every pool of these tests has: the controller keeps one it finds on its disk.
const POOL_ID: &str = "abcd1234";

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/github-runner-pool.sh")
}

/// Where this machine has `tool`, if it has it.
fn on_this_machine(tool: &str) -> Option<PathBuf> {
    let output = finish(
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {tool}")),
        "sh, asked where a program is,",
    );
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && path.starts_with('/')).then(|| PathBuf::from(path))
}

fn which(tool: &str) -> PathBuf {
    on_this_machine(tool).unwrap_or_else(|| {
        panic!(
            "this test needs bash, curl, jq, openssl and flock on this machine; {tool} is missing"
        )
    })
}

/// A list the script declares as `NAME='word word ...'`: `POOL_PROGRAMS`, every program it starts, or `POOL_PACKAGES`,
/// the packages its first boot installs.
fn declared(list: &str) -> Vec<String> {
    let text = fs::read_to_string(script()).expect("the script");
    let opening = format!("\n{list}='");
    let start = text
        .find(&opening)
        .unwrap_or_else(|| panic!("the script declares {list}"))
        + opening.len();
    let end = start + text[start..].find('\'').expect("the closing quote");
    text[start..end]
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

/// Fills `tools` with the programs the script declares, and bash for the script itself: this machine's own program
/// where it has one, a stand-in that does nothing where it has not. Programs in `without` and programs that `beside`
/// already holds a stand-in for are left out.
fn declared_programs(tools: &Path, beside: Option<&Path>, without: &[&str]) {
    fs::create_dir_all(tools).expect("the tools directory");
    for program in declared("POOL_PROGRAMS") {
        if without.contains(&program.as_str())
            || beside.is_some_and(|dir| dir.join(&program).exists())
        {
            continue;
        }
        match on_this_machine(&program) {
            Some(real) => std::os::unix::fs::symlink(real, tools.join(&program)).expect("a link"),
            None => executable(&tools.join(&program), "#!/bin/sh\n"),
        }
    }
    std::os::unix::fs::symlink(which("bash"), tools.join("bash")).expect("a link");
}

/// The environment that makes bash write the name of every program it does not find into `record`. bash calls a
/// function of this name for a command that is not on the `PATH`, whatever the command's own output was sent to.
fn report_missing_programs(record: &Path) -> [(&'static str, String); 2] {
    [
        (
            "BASH_FUNC_command_not_found_handle%%",
            "() { printf '%s\\n' \"$1\" >>\"$TEST_NOT_FOUND\"; return 127\n}".to_string(),
        ),
        ("TEST_NOT_FOUND", record.display().to_string()),
    ]
}

fn executable(path: &Path, text: &str) {
    fs::write(path, text).expect("a script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("0755");
}

fn settings(classes: Value, max_slots: u64, url: &str) -> Value {
    json!({
        "url": url,
        "runnerGroupId": 7,
        "maxSlots": max_slots,
        "reserveMemory": "2GiB",
        "classes": classes,
        "dockerCache": "90GiB",
        "dependencyCache": "30GiB",
        "runnerImage": RUNNER_IMAGE,
        "dockerImage": DOCKER_IMAGE
    })
}

fn small(slots: u64) -> Value {
    json!({ "name": "small", "labels": ["self-hosted", "linux", "x64", "arca"], "cpu": 2, "memory": "4GiB", "slots": slots })
}

impl Pool {
    /// A scratch machine: the settings as cloud-init would have written them, an empty secrets directory, and the
    /// stand-ins on the controller's `PATH`. Nothing runs yet.
    fn new(settings: &Value, memory_total: u64, memory_available: u64) -> Pool {
        bound_the_file();
        for tool in ["bash", "jq", "openssl", "flock"] {
            which(tool);
        }
        let curl = which("curl");
        let dir = std::env::temp_dir().join(format!(
            "arca-runner-pool-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        for sub in ["bin", "secrets", "docker", "cgroup", "etc"] {
            fs::create_dir_all(dir.join(sub)).expect("scratch");
        }
        fs::write(dir.join("etc/settings.json"), settings.to_string()).expect("settings");
        fs::create_dir_all(dir.join("state")).expect("scratch");
        fs::write(dir.join("state/pool-id"), format!("{POOL_ID}\n")).expect("the pool id");
        let pool = Pool {
            dir,
            child: None,
            env: Vec::new(),
        };
        pool.memory(memory_total, memory_available);
        fs::write(pool.dir.join("cpu-status"), "Cpus_allowed_list:\t0-63\n").expect("CPUs");
        let lxcfs = pool.dir.join("lxcfs");
        fs::create_dir_all(lxcfs.join("proc")).expect("fake LXCFS");
        for file in ["meminfo", "cpuinfo", "stat", "loadavg", "swaps", "uptime"] {
            fs::write(lxcfs.join("proc").join(file), "").expect("an LXCFS file");
        }
        fs::write(
            pool.dir.join("mountinfo"),
            format!(
                "41 29 0:42 / {} rw - fuse.lxcfs lxcfs rw\n",
                lxcfs.display()
            ),
        )
        .expect("a mounted LXCFS");
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/runner_pool/fake-docker.sh"),
            pool.dir.join("bin/docker"),
        )
        .expect("the fake docker");
        fs::set_permissions(
            pool.dir.join("bin/docker"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("0755");
        std::os::unix::fs::symlink("docker", pool.dir.join("bin/nsenter"))
            .expect("the fake nsenter");
        executable(
            &pool.dir.join("bin/systemctl"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{}'\n",
                pool.dir.join("systemctl.log").display()
            ),
        );
        // Layering the runner's files is a mount, which only root makes: a stand-in records it and makes the
        // directory, or fails as a machine without overlay would.
        executable(
            &pool.dir.join("bin/mount"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{0}'\n[ ! -e '{1}' ] || exit 32\nfor last; do :; done\nmkdir -p \"$last\"\n",
                pool.dir.join("mount.log").display(),
                pool.dir.join("no-overlay").display()
            ),
        );
        executable(
            &pool.dir.join("bin/umount"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{}'\n",
                pool.dir.join("umount.log").display()
            ),
        );
        // The real curl, with every argument recorded: a credential on a command line would be seen here.
        executable(
            &pool.dir.join("bin/curl"),
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{}'\nexec '{}' \"$@\"\n",
                pool.dir.join("curl.log").display(),
                curl.display()
            ),
        );
        // Every other program the script declares, and none it does not.
        declared_programs(&pool.dir.join("tools"), Some(&pool.dir.join("bin")), &[]);
        pool
    }

    fn memory(&self, total: u64, available: u64) {
        let text = format!(
            "MemTotal:       {} kB\nMemFree:        {} kB\nMemAvailable:   {} kB\n",
            total / 1024,
            available / 1024,
            available / 1024
        );
        fs::write(self.dir.join("meminfo.new"), text).expect("meminfo");
        fs::rename(self.dir.join("meminfo.new"), self.dir.join("meminfo")).expect("meminfo");
    }

    /// What Arca does at `instance_start`: one private file per secret.
    fn secret(&self, name: &str, value: &str) {
        let path = self.dir.join("secrets").join(name);
        fs::write(&path, value).expect("a secret");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("0600");
    }

    fn start(&mut self, github: &Github) {
        // The stand-ins and the declared programs only: what the script starts without declaring is not found.
        let path = format!(
            "{}:{}",
            self.dir.join("bin").display(),
            self.dir.join("tools").display()
        );
        let out = fs::File::create(self.dir.join("out.log")).expect("the output");
        let child = Command::new("bash")
            .arg(script())
            .arg("run")
            .env("PATH", path)
            .env("POOL_NAME", "pool1")
            .env("POOL_SETTINGS", self.dir.join("etc/settings.json"))
            .env("POOL_SECRETS", self.dir.join("secrets"))
            .env("POOL_STATE", self.dir.join("state"))
            .env("POOL_LOGS", self.dir.join("logs"))
            .env("POOL_RUN", self.dir.join("run"))
            .env("POOL_CGROUP", self.dir.join("cgroup"))
            .env("POOL_MEMINFO", self.dir.join("meminfo"))
            .env("POOL_CPU_STATUS", self.dir.join("cpu-status"))
            .env("POOL_LXCFS", self.dir.join("lxcfs"))
            .env("POOL_MOUNTINFO", self.dir.join("mountinfo"))
            .env("POOL_UNITS", self.dir.join("units"))
            .env("POOL_API_URL", &github.url)
            .env("POOL_TICK", "0.1")
            .env("POOL_POLL", "0.1")
            .env("POOL_STATUS_EVERY", "1")
            .env("POOL_READY_WAIT", "5")
            .env("POOL_BACKOFF_MAX", "1")
            // What the controller gives its slots to clean up when it stops. It goes on as soon as they have, so the
            // sixty seconds are a bound. With ten, slots that are slow on a loaded machine are left half cleaned, and
            // a test that looks at what a stop leaves then fails with nothing wrong.
            .env("POOL_STOP_WAIT", "60")
            .env("POOL_REFUSE_EVERY", "1")
            .env("POOL_GROUP_EVERY", "1")
            .envs(report_missing_programs(&self.dir.join("not-found.log")))
            .env("FAKE_PATH", std::env::var("PATH").unwrap_or_default())
            .envs(self.env.iter().map(|(key, value)| (*key, value.as_str())))
            .env("FAKE_DOCKER_DIR", self.dir.join("docker"))
            .env("FAKE_CGROUP", self.dir.join("cgroup"))
            .env("FAKE_GITHUB", &github.url)
            .env("FAKE_RUNNER_IMAGE", RUNNER_IMAGE)
            .env("FAKE_REAL_CURL", which("curl"))
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the output"))
            .stderr(out)
            .process_group(0)
            .spawn()
            .expect("the controller starts");
        CONTROLLERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(child.id());
        self.child = Some(child);
    }

    /// Stops the controller as systemd does, with SIGTERM, and returns its exit code.
    fn stop(&mut self) -> Option<i32> {
        self.child.as_ref()?;
        let sent = self.term();
        self.stopped(sent)
    }

    /// Sends the controller SIGTERM, as systemd does, says whether it was sent, and returns once the stop has reached
    /// the pool. The process that takes the signal is not the one that does the pool's work: it lets go of the line
    /// the work reads its stop from, and that is one step after the signal. A test that goes on the moment the signal
    /// is sent would race that step, so the step itself is waited for, with a bound.
    fn term(&self) -> bool {
        let child = self.child.as_ref().expect("a controller that runs");
        let sent = signal("TERM", i64::from(child.id()));
        let deadline = Instant::now() + Duration::from_secs(GONE_SECONDS);
        while sent && holds_the_stop_line(child.id()) {
            assert!(
                Instant::now() < deadline,
                "the controller was sent SIGTERM and still held its stop line open {GONE_SECONDS} seconds later:\n{}",
                self.output()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        sent
    }

    /// Waits for a controller that was sent SIGTERM, and returns its exit code.
    fn stopped(&mut self, sent: bool) -> Option<i32> {
        let mut child = self.child.take()?;
        let deadline = Instant::now() + Duration::from_secs(STOP_SECONDS);
        let code = loop {
            if let Some(status) = child.try_wait().expect("the controller's status") {
                break status.code();
            }
            if !sent || Instant::now() >= deadline {
                // It is not left behind, and the test does not wait for it any longer.
                end_controller(&mut child);
                panic!(
                    "the controller did not stop within {STOP_SECONDS} seconds of SIGTERM (signal sent: {sent}):\n{}",
                    self.output()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // What it left in its process group goes too: a pause it had started outlives it otherwise.
        signal("KILL", -i64::from(child.id()));
        CONTROLLERS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|pid| *pid != child.id());
        let strays = self.read("not-found.log");
        assert!(
            strays.is_empty(),
            "the controller started programs its script does not declare in POOL_PROGRAMS, so the first boot neither \
             installs nor checks them:\n{strays}"
        );
        code
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.dir.join(file)).unwrap_or_default()
    }

    fn output(&self) -> String {
        self.read("out.log")
    }

    /// The job records, without the header line: one list of fields per job.
    fn jobs(&self) -> Vec<Vec<String>> {
        format!(
            "{}{}",
            self.read("logs/jobs.tsv.1"),
            self.read("logs/jobs.tsv")
        )
        .lines()
        .filter(|line| !line.starts_with("finished\t"))
        .map(|line| line.split('\t').map(str::to_string).collect())
        .collect()
    }

    fn containers(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.join("docker/containers"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Everything the controller wrote or ran: its output, its files, and the arguments of every command it started.
    fn everything_written(&self) -> String {
        fn walk(dir: &Path, out: &mut String) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                // The secrets are Arca's files, and the run directory is the controller's private memory (mode 0700
                // on a tmpfs in the machine): the minted token and a pasted key put back into lines live there.
                // The tools directory is this machine's own programs, linked.
                if path.ends_with("secrets") || path.ends_with("run") || path.ends_with("tools") {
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

impl Drop for Pool {
    fn drop(&mut self) {
        // A test that failed comes here with its controller still running. Nothing here may wait without a bound:
        // this once waited for a controller that a `kill` program had not killed, and the job never ended.
        if let Some(mut child) = self.child.take() {
            end_controller(&mut child);
        }
        // A played runner ends when its container's directory is gone.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait_for(pool: &Pool, what: &str, mut ready: impl FnMut() -> bool) {
    // The bound only keeps a test from waiting for ever: what is waited for is the same, however long the machine
    // takes. Thirty seconds was once too short on a loaded pool.
    let deadline = Instant::now() + Duration::from_secs(120);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}; the controller wrote:\n{}",
            pool.output()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The last status block's totals line.
fn totals(pool: &Pool) -> String {
    pool.read("logs/status.txt")
        .lines()
        .rev()
        .find(|line| line.contains(" totals "))
        .unwrap_or("")
        .to_string()
}

/// Asserts that nothing the controller wrote or ran holds one of `secrets`.
fn no_credential(pool: &Pool, secrets: &[String]) {
    let written = pool.everything_written();
    assert!(
        written.contains("generate-jitconfig"),
        "the record of curl's arguments is read"
    );
    for secret in secrets {
        assert!(secret.len() >= 12, "a credential to look for");
        assert!(
            !written.contains(secret.as_str()),
            "a credential was written or put on a command line: it begins {}",
            &secret[..6]
        );
    }
}

/// The lines of a PEM key that are the key itself.
fn key_lines(pem: &str) -> Vec<String> {
    pem.lines()
        .filter(|line| !line.starts_with("-----") && line.len() >= 20)
        .map(str::to_string)
        .collect()
}

#[test]
fn each_slot_starts_with_its_own_cpus_and_the_lxcfs_proc_files() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut large = class_of("large", "9GiB", 1);
    large["cpu"] = json!(6);
    let mut pool = Pool::new(
        &settings(
            json!([small(2), large]),
            3,
            &format!("https://github.com/{ORG}"),
        ),
        64 * GIB,
        60 * GIB,
    );
    fs::write(
        pool.dir.join("cpu-status"),
        "Cpus_allowed_list:\t2-4,6-12\n",
    )
    .expect("CPUs");
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "all three runner and daemon pairs", || {
        pool.read("logs/status.txt").contains("idle=3")
    });

    let calls = pool.read("docker/calls.log");
    let mut used = BTreeSet::new();
    for (slot, count, memory) in [(0, 2, 4), (1, 2, 4), (2, 6, 9)] {
        let cpus_for = |container| {
            let prefix = format!("run -d --name pool1-s{slot}-{container} ");
            let run = calls
                .lines()
                .find(|line| line.starts_with(&prefix))
                .expect(&prefix);
            for file in ["meminfo", "cpuinfo", "stat", "loadavg", "swaps", "uptime"] {
                let mount = format!(
                    "--mount type=bind,source={}/lxcfs/proc/{file},target=/proc/{file},readonly",
                    pool.dir.display()
                );
                assert!(run.contains(&mount), "{run}");
            }
            run.split_whitespace()
                .skip_while(|arg| *arg != "--cpuset-cpus")
                .nth(1)
                .expect(run)
        };
        let cpus = cpus_for("run");
        assert_eq!(cpus_for("dind"), cpus);
        let cpu_ids = cpus.split(',').map(|cpu| cpu.parse::<u32>().expect(cpus));
        assert_eq!(cpu_ids.clone().count(), count);
        for cpu in cpu_ids {
            assert!(
                (2..=4).contains(&cpu) || (6..=12).contains(&cpu),
                "CPU {cpu}"
            );
            assert!(used.insert(cpu), "CPU {cpu} is assigned to two slots");
        }
        let slice = pool.read(&format!("units/arcapool-s{slot}.slice"));
        assert!(slice.contains(&format!("AllowedCPUs={cpus}\n")), "{slice}");
        assert!(
            slice.contains(&format!("MemoryMax={}\n", memory * GIB)),
            "{slice}"
        );
    }
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn the_slot_budget_names_cpus_and_keeps_slots_without_cpus_queued() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(
            json!([small(2), class_of("other", "4GiB", 1)]),
            2,
            &format!("https://github.com/{ORG}"),
        ),
        64 * GIB,
        60 * GIB,
    );
    fs::write(pool.dir.join("cpu-status"), "Cpus_allowed_list:\t0-3\n").expect("CPUs");
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(
        &pool,
        "two slots with CPUs and one waiting for CPUs",
        || {
            let status = pool.read("logs/status.txt");
            status.contains("idle=2") && status.contains("queued (needs 2 dedicated CPUs)")
        },
    );
    let warning = "WARNING: the 3 slots ask for 6 CPUs together and the machine has 4 CPUs";
    assert!(pool.output().contains(warning));
    assert!(pool.read("logs/status.txt").contains(warning));
    assert_eq!(live_slots(&github), ["0", "2"]);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn ceiling_memory_admits_more_slots_and_preserves_their_limits_and_the_machine_reserve() {
    let scratch = scratch_dir();
    let mut config = settings(
        json!([class_of("large", "8GiB", 4)]),
        4,
        &format!("https://github.com/{ORG}"),
    );
    config["reserveMemory"] = json!("4GiB");
    for (policy, expected) in [("reserved", 3), ("ceiling", 4)] {
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        github.state().tokens.push(PAT.to_string());
        config["memory"] = json!(policy);
        let mut pool = Pool::new(&config, 32 * GIB, 28 * GIB);
        pool.secret("GITHUB_TOKEN", PAT);
        pool.start(&github);
        wait_for(
            &pool,
            "the expected number of slots under the memory policy",
            || {
                pool.read("logs/status.txt").contains(&format!(
                    "idle={expected} starting=0 queued={}",
                    4 - expected
                ))
            },
        );
        assert_eq!(github.registrations().len(), expected);
        let parent = pool.read("units/arcapool.slice");
        let status = pool.read("logs/status.txt");
        if policy == "ceiling" {
            assert!(
                parent.contains(&format!("MemoryMax={}\n", 28 * GIB)),
                "{parent}"
            );
            assert!(
                status.contains("memory_ceilings=32768MiB memory_budget=28672MiB"),
                "{status}"
            );
        } else {
            assert!(parent.is_empty(), "{parent}");
            assert!(
                status.contains("memory_reserved=24576MiB of 28672MiB"),
                "{status}"
            );
        }
        let calls = pool.read("docker/calls.log");
        for slot in live_slots(&github) {
            let slice = pool.read(&format!("units/arcapool-s{slot}.slice"));
            assert!(
                slice.contains(&format!("MemoryMax={}\n", 8 * GIB)),
                "{slice}"
            );
            assert!(calls.lines().any(|run| {
                run.starts_with(&format!("run -d --name pool1-s{slot}-run "))
                    && run.contains("target=/proc/meminfo,readonly")
            }));
        }
        assert_eq!(pool.stop(), Some(0));
    }
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn slots_wait_for_lxcfs_before_registering_in_either_mode() {
    for persistent in [false, true] {
        let scratch = scratch_dir();
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        github.state().tokens.push(PAT.to_string());
        github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
        let mut config = settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}"));
        if persistent {
            config["registration"] = json!("registration-token");
            config["runnerGroup"] = json!("arca-pool");
        }
        let mut pool = Pool::new(&config, 64 * GIB, 60 * GIB);
        pool.secret("GITHUB_TOKEN", PAT);
        pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
        let mountinfo = pool.read("mountinfo");
        fs::write(pool.dir.join("mountinfo"), "").expect("unmounted LXCFS");
        fs::remove_file(pool.dir.join("lxcfs/proc/meminfo")).expect("required LXCFS file");
        fs::remove_file(pool.dir.join("lxcfs/proc/uptime")).expect("optional LXCFS file");
        pool.start(&github);
        wait_for(&pool, "LXCFS failure before registration", || {
            pool.output().contains("LXCFS is not mounted at")
        });
        assert!(github.registrations().is_empty());
        assert!(github.state().registered.is_empty());

        fs::write(pool.dir.join("mountinfo"), mountinfo).expect("mounted LXCFS");
        wait_for(&pool, "the missing LXCFS file is named", || {
            let output = pool.output();
            output.contains("LXCFS is missing") && output.contains("/lxcfs/proc/meminfo")
        });
        assert!(github.registrations().is_empty());
        assert!(github.state().registered.is_empty());

        fs::write(pool.dir.join("lxcfs/proc/meminfo"), "").expect("LXCFS meminfo restored");
        wait_for(&pool, "the runner started once LXCFS is mounted", || {
            pool.read("logs/status.txt").contains("idle=1")
        });
        let calls = pool.read("docker/calls.log");
        assert!(!calls.contains("target=/proc/uptime"));
        if persistent {
            assert!(calls.lines().any(|line| {
                line.starts_with("run --rm --name pool1-s0-reg ")
                    && line.contains("--cpuset-cpus 0,1")
                    && line.contains("target=/proc/meminfo,readonly")
            }));
        }
        assert_eq!(pool.stop(), Some(0));
        let _ = fs::remove_dir_all(scratch);
    }
}

#[test]
fn an_app_registers_a_fresh_runner_per_job_replaces_it_and_prints_no_credential() {
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let key = github.app_key();
    let classes = json!([
        small(2),
        { "name": "large", "labels": ["self-hosted", "linux", "x64", "arca-large"], "cpu": 8, "memory": "8GiB", "slots": 1 }
    ]);
    let mut pool = Pool::new(
        &settings(classes, 3, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    // Without a credential the controller waits, says which secrets to set, and asks GitHub nothing.
    pool.start(&github);
    wait_for(&pool, "the wait for a credential", || {
        pool.output().contains("waiting for a credential: set GITHUB_APP_CLIENT_ID and GITHUB_APP_PRIVATE_KEY, or GITHUB_TOKEN, with service_secret_set, then run instance_start")
    });
    assert!(github.state().seen.is_empty());
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    pool.secret("GITHUB_APP_PRIVATE_KEY", &key);
    // A token is set too: the App is the one used, and the pool says so.
    pool.secret("GITHUB_TOKEN", PAT);

    // Every slot registers one runner, with its class's labels, and the runner connects.
    wait_for(&pool, "three idle runners", || github.live().len() == 3);
    let first = github.live();
    let mut labels: Vec<String> = first.iter().map(|runner| runner.labels.join(",")).collect();
    labels.sort();
    assert_eq!(
        labels,
        vec![
            "self-hosted,linux,x64,arca",
            "self-hosted,linux,x64,arca",
            "self-hosted,linux,x64,arca-large"
        ]
    );
    assert!(
        first
            .iter()
            .all(|runner| runner.name.starts_with("pool1-abcd1234-"))
    );
    let output = pool.output();
    assert!(
        output.contains("signing in as the GitHub App: GITHUB_TOKEN is set too and is not used")
    );
    assert!(output.contains(
        "registering runners in runner group 7 \"arca pool\", selected repositories only, public repositories off"
    ));
    // The App's key signed two requests, and one installation token serves every registration.
    {
        let state = github.state();
        assert_eq!(state.minted.len(), 1);
        assert_eq!(state.jwts.len(), 2);
        let paths: Vec<&str> = state.seen.iter().map(|seen| seen.path.as_str()).collect();
        assert_eq!(
            &paths[..2],
            [
                "/orgs/example-org/installation",
                "/app/installations/4242/access_tokens"
            ]
        );
    }
    for registration in github.registrations() {
        assert_eq!(
            registration.authorization,
            format!("Bearer {}", github.state().minted[0])
        );
        // What is asked of GitHub: a name of this pool, the runner group, the class's labels and the work folder.
        let asked: Value = serde_json::from_str(&registration.body).expect("the request");
        assert_eq!(registration.method, "POST");
        assert_eq!(
            asked
                .as_object()
                .expect("an object")
                .keys()
                .collect::<Vec<_>>(),
            ["labels", "name", "runner_group_id", "work_folder"]
        );
        assert!(
            asked["name"]
                .as_str()
                .unwrap()
                .starts_with("pool1-abcd1234-")
        );
        assert_eq!(asked["runner_group_id"], 7);
    }

    // Four jobs: three for the small class, one that only the large class's labels take.
    for name in ["build", "test", "lint"] {
        github.queue(&["self-hosted", "arca"], name, 0.4);
    }
    github.queue(&["arca-large"], "integration", 0.4);
    wait_for(&pool, "four finished jobs", || pool.jobs().len() == 4);
    // Each finished runner is replaced by a fresh registration, so three are idle again.
    wait_for(&pool, "three fresh idle runners", || {
        github.live().len() == 3 && github.state().runners.len() == 7
    });
    {
        let state = github.state();
        // One job per runner: no registration was handed a second one, and no name was used twice.
        assert!(state.runners.iter().all(|runner| runner.jobs <= 1));
        assert_eq!(
            state
                .runners
                .iter()
                .filter(|runner| runner.jobs == 1)
                .count(),
            4
        );
        let mut names: Vec<&str> = state
            .runners
            .iter()
            .map(|runner| runner.name.as_str())
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 7);
        let mut configs: Vec<&str> = state
            .runners
            .iter()
            .map(|runner| runner.jit.as_str())
            .collect();
        configs.sort();
        configs.dedup();
        assert_eq!(configs.len(), 7);
        assert!(state.live_max <= 3);
    }
    // Each job's record: its slot's class and labels, its name and result, how long it took, its memory peak and its
    // CPU seconds (the numbers the fake slice reports).
    let mut jobs = pool.jobs();
    jobs.sort_by(|a, b| a[4].cmp(&b[4]));
    assert_eq!(
        jobs.iter().map(|job| job[4].as_str()).collect::<Vec<_>>(),
        ["build", "integration", "lint", "test"]
    );
    for job in &jobs {
        assert_eq!(job.len(), 10, "{job:?}");
        let large = job[4] == "integration";
        assert_eq!(job[2], if large { "large" } else { "small" });
        assert_eq!(
            job[3],
            if large {
                "self-hosted,linux,x64,arca-large"
            } else {
                "self-hosted,linux,x64,arca"
            }
        );
        assert_eq!(job[5], "Succeeded");
        assert!(job[6].parse::<u64>().expect("seconds") <= 5);
        assert_eq!(job[7], "1610612736");
        assert_eq!(job[8], "73.4");
        assert!(job[9].starts_with(&format!("pool1-abcd1234-{}-{}-", job[2], job[1])));
    }
    let output = pool.output();
    assert!(output.contains("name=\"integration\" result=Succeeded"));
    assert!(output.contains("peak_memory_mib=1536 cpu_seconds=73.4"));
    wait_for(&pool, "a status block after the jobs", || {
        totals(&pool).contains("busy=0 idle=3 starting=0 queued=0 jobs_done=4 failures=0")
    });
    let status = pool.read("logs/status.txt");
    assert!(status.contains("class small last 3 jobs:"), "{status}");
    // The finished jobs are repeated in the block, so service_logs still reaches them after many blocks, and the
    // block names the pool, its id and its runner group.
    assert_eq!(
        status.matches("recent job finished=").count(),
        4,
        "{status}"
    );
    assert!(
        status.contains("name=\"integration\" result=Succeeded")
            && status.contains("peak_memory_mib=1536 cpu_seconds=73.4"),
        "{status}"
    );
    assert!(
        status.contains("pool pool1 id abcd1234 for https://github.com/example-org, runner group 7 \"arca pool\", selected repositories only, public repositories off"),
        "{status}"
    );
    assert!(status.contains("runner_updates=0"), "{status}");
    assert!(
        status.contains("peak memory avg 1536 MiB max 1536 MiB"),
        "{status}"
    );
    assert!(
        status.contains("memory_reserved=16384MiB of 63488MiB slots_cap=3"),
        "{status}"
    );

    // Each slot's slice caps memory at the slot's size, without swap, and CPU at its count.
    let slice = pool.read("units/arcapool-s0.slice");
    assert!(
        slice.contains("MemoryMax=4294967296\nMemorySwapMax=0\nCPUQuota=200%"),
        "{slice}"
    );
    assert!(
        pool.read("units/arcapool-s2.slice")
            .contains("MemoryMax=8589934592\nMemorySwapMax=0\nCPUQuota=800%")
    );
    // The commands: only the slot's Docker daemon is privileged, both containers are in the slot's slice, the runner
    // shares the daemon's network, and after a job both are removed and the slice is stopped.
    let calls = pool.read("docker/calls.log");
    let runs: Vec<&str> = calls
        .lines()
        .filter(|line| line.starts_with("run "))
        .collect();
    assert_eq!(runs.len(), 14);
    for run in &runs {
        let daemon = run.contains(DOCKER_IMAGE);
        assert_eq!(run.contains("--privileged"), daemon, "{run}");
        // A runner starts from the pool's own runner image, never from the pinned image as it is.
        assert_eq!(run.contains(&format!(" {RUNNER_TAG}")), !daemon, "{run}");
        assert!(!run.contains(RUNNER_IMAGE), "{run}");
        assert!(run.contains("--cgroup-parent arcapool-s"), "{run}");
        assert!(run.contains("--label arca.pool=pool1"), "{run}");
        // The runner and its daemon share one layered copy of the runner's files, at the runner's own path: the
        // runner writes it and the daemon reads it. The tools are no mount of their own, so a runner can replace
        // them when GitHub tells it to update itself, and the daemon then sees the new ones.
        assert!(!run.contains(":/home/runner/externals"), "{run}");
        assert_eq!(
            run.contains("/layer/home:/home/runner:ro "),
            daemon,
            "{run}"
        );
        assert_eq!(run.contains("/layer/home:/home/runner "), !daemon, "{run}");
        if !daemon {
            assert!(run.contains("--network container:pool1-s"), "{run}");
            // The configuration is a file on the controller's run directory, read by the container's own command:
            // it is neither on the command line nor in the container's environment as Docker records it.
            assert!(!run.contains("ACTIONS_RUNNER_INPUT_JITCONFIG -e"), "{run}");
            assert!(
                run.contains("/run/jit/") && run.contains(":/run/arca/jitconfig:ro"),
                "{run}"
            );
            assert!(
                run.ends_with("/bin/bash -c ACTIONS_RUNNER_INPUT_JITCONFIG=$(cat /run/arca/jitconfig) && export ACTIONS_RUNNER_INPUT_JITCONFIG && exec /home/runner/run.sh"),
                "{run}"
            );
        }
    }
    assert!(calls.contains("rm -fv pool1-s0-run\n"));
    assert!(calls.contains("rm -fv pool1-s0-dind\n"));
    assert!(
        pool.read("systemctl.log")
            .contains("stop arcapool-s0.slice")
    );
    // The layered copy: the pinned image's files below, a fresh layer for each job above, taken away after it.
    let state_dir = pool.dir.join("state");
    let mounts = pool.read("mount.log");
    let first = mounts.lines().next().expect("a mount");
    let lower = first
        .split("lowerdir=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .expect("a lower layer");
    assert!(
        lower.starts_with(&format!("{}/runner-home/", state_dir.display())),
        "{first}"
    );
    assert!(calls.contains(&format!("cp -a pool1-externals:/home/runner/. {lower}/")));
    for slot in 0..3 {
        let layer = format!("{}/slots/{slot}/layer", state_dir.display());
        assert!(
            mounts.contains(&format!(
                "-t overlay overlay -o lowerdir={lower},upperdir={layer}/upper,workdir={layer}/work {layer}/home"
            )),
            "{mounts}"
        );
        assert!(
            pool.read("umount.log")
                .contains(&format!("-l {layer}/home"))
        );
        // While its runner waits for a job the slot's layer is there.
        assert!(std::path::Path::new(&layer).join("home").is_dir());
    }
    assert_eq!(mounts.lines().count(), 7, "one fresh layer for each runner");

    // Stopping: the idle runners are taken off GitHub and nothing is left running.
    let idle: Vec<u64> = github.live().iter().map(|runner| runner.id).collect();
    assert_eq!(pool.stop(), Some(0));
    assert!(pool.output().ends_with("arca-runner-pool: stopped\n"));
    assert_eq!(pool.containers(), Vec::<String>::new());
    // Every slot's layer is taken away with its runner.
    for slot in 0..3 {
        assert!(!state_dir.join(format!("slots/{slot}/layer")).exists());
    }
    {
        let state = github.state();
        for id in idle {
            assert!(
                state
                    .runners
                    .iter()
                    .any(|runner| runner.id == id && runner.deleted)
            );
        }
    }

    // No credential anywhere: not the key, not a signed token, not the installation token, not a runner's
    // configuration. The controller's output, its files and every command line it started were read.
    let mut secrets = key_lines(&key);
    secrets.push(PAT.to_string());
    {
        let state = github.state();
        secrets.extend(state.minted.iter().cloned());
        secrets.extend(state.jwts.iter().cloned());
        secrets.extend(state.runners.iter().map(|runner| runner.jit.clone()));
        // The token that was not used was never sent either.
        assert!(
            state
                .seen
                .iter()
                .all(|seen| !seen.authorization.contains(PAT))
        );
    }
    no_credential(&pool, &secrets);
    // No configuration file is left behind in the controller's run directory.
    assert_eq!(
        fs::read_dir(pool.dir.join("run/jit"))
            .expect("the directory")
            .count(),
        0
    );
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_slot_starts_only_with_memory_for_its_whole_size_and_under_the_cap() {
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");

    // Four slots of 4GiB on a machine with 13GiB, 2GiB of it kept back: two fit, and a third would need 12 of 11.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(json!([small(4)]), 4, &format!("https://github.com/{ORG}")),
        13 * GIB,
        12 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "two idle runners", || github.live().len() == 2);
    wait_for(&pool, "the status of the two that wait", || {
        totals(&pool).contains("busy=0 idle=2 starting=0 queued=2")
    });
    let status = pool.read("logs/status.txt");
    assert_eq!(
        status
            .matches("queued (waiting for 4096 MiB of unreserved memory)")
            .count(),
        2,
        "{status}"
    );
    assert!(
        status.contains("memory_reserved=8192MiB of 11264MiB slots_cap=4"),
        "{status}"
    );
    // Sizes that can never all run at once are said with their numbers, at the start and in every status block: a
    // machine reports less memory than its size, and a slot left queued beside idle ones is otherwise a riddle.
    let too_much = "arca-runner-pool: WARNING: the 4 slots ask for 16384 MiB together and the machine has 11264 MiB for slots (the 13312 MiB it reports, less reserveMemory 2048 MiB): 5120 MiB too much, so they never all run at once. A machine reports less memory than the size it was given. Make the slots or reserveMemory smaller, or the machine larger, in the template, and create the pool again\n";
    assert!(status.contains(too_much), "{status}");
    assert!(pool.output().matches(too_much).count() >= 2);
    // Jobs flow through the two that fit, and at no moment were more than two runners alive.
    for n in 0..6 {
        github.queue(&["arca"], &format!("job-{n}"), 0.2);
    }
    wait_for(&pool, "six finished jobs", || pool.jobs().len() == 6);
    wait_for(&pool, "two idle runners again", || github.live().len() == 2);
    assert_eq!(github.state().live_max, 2);
    assert_eq!(github.state().runners.len(), 8);
    // A fine-grained token is used as it is: the App's endpoints are never asked.
    assert!(
        github
            .state()
            .seen
            .iter()
            .all(|seen| !seen.path.contains("/app/")
                && !seen.path.ends_with("/installation")
                && seen.authorization == format!("Bearer {PAT}"))
    );
    assert_eq!(pool.stop(), Some(0));
    no_credential(&pool, &[PAT.to_string()]);
    drop(pool);

    // Memory that is free now counts too: with less free than one slot's size nothing starts, whatever is unreserved.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(json!([small(2)]), 2, &format!("https://github.com/{ORG}")),
        64 * GIB,
        3 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "both slots waiting for free memory", || {
        pool.read("logs/status.txt")
            .matches("queued (waiting for 4096 MiB of free memory)")
            .count()
            == 2
    });
    assert!(github.registrations().is_empty());
    pool.memory(64 * GIB, 40 * GIB);
    wait_for(&pool, "both slots started once memory is free", || {
        github.live().len() == 2
    });
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // A slot larger than all the memory there is for slots never starts. With more slots than places the pool says
    // nothing about all of them together, so this is said on its own, with the class (once) and the numbers.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let big = json!({ "name": "big", "labels": ["self-hosted", "linux", "x64", "arca-large"], "cpu": 2, "memory": "16GiB", "slots": 2 });
    let mut pool = Pool::new(
        &settings(
            json!([small(1), big]),
            2,
            &format!("https://github.com/{ORG}"),
        ),
        13 * GIB,
        12 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "the one runner that fits", || {
        github.live().len() == 1
    });
    let never = "arca-runner-pool: WARNING: a slot of these classes is larger than the 11264 MiB the machine has for slots (the 13312 MiB it reports, less reserveMemory 2048 MiB): big (16384 MiB). Such a slot never starts, and the jobs that ask for its labels wait for ever. Make the class or reserveMemory smaller, or the machine larger, in the template, and create the pool again\n";
    wait_for(&pool, "the warning in a status block", || {
        pool.read("logs/status.txt").contains(never)
    });
    assert!(pool.output().matches(never).count() >= 2);
    assert!(!pool.output().contains("slots ask for"));
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // The cap: four slots that all fit in memory, and three places. The fourth waits for a place and takes its turn
    // when a job ends.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(json!([small(4)]), 3, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    // A small bound on the job file, so it is set aside while the jobs run.
    pool.env.push(("POOL_JOBS_MAX", "600".to_string()));
    pool.start(&github);
    wait_for(&pool, "three idle runners", || github.live().len() == 3);
    wait_for(&pool, "the status of the one that waits", || {
        pool.read("logs/status.txt")
            .contains("queued (waiting for a place: 3 slots is the cap)")
    });
    // Eight jobs, and no more yet: what follows about the job file is exact for eight. A line is some 120 bytes, so
    // the file passes its 600 bytes at the fifth and is set aside once; the three that can follow do not fill it
    // again. With more jobs it is set aside a second time and the pool, which keeps one file, drops the first batch:
    // that is why nothing below counts finished jobs from these files once more than eight have run.
    for n in 0..8 {
        github.queue(&["arca"], &format!("job-{n}"), 0.2);
    }
    wait_for(&pool, "eight finished jobs", || pool.jobs().len() == 8);
    // The job file is bounded: past its limit it is set aside once, with its header written again, and the summary
    // still counts the jobs in both.
    wait_for(&pool, "the summary over both job files", || {
        pool.read("logs/status.txt")
            .contains("class small last 8 jobs:")
    });
    let aside = pool.read("logs/jobs.tsv.1");
    assert!(
        aside.starts_with("finished\tslot\t") && aside.lines().count() >= 3,
        "{aside}"
    );
    assert!(pool.read("logs/jobs.tsv").contains("finished\tslot\t"));
    assert!(pool.read("logs/jobs.tsv").len() < 1200);
    assert!(!pool.dir.join("logs/jobs.tsv.2").exists());
    // The slot that waited gets the place the first finished job frees. Whether its runner is ready before the other
    // three have taken all eight jobs is a matter of timing, so jobs are given one at a time until it has had one.
    // What has finished is read from GitHub's side, where every runner says when its job is done: the pool's job
    // files are bounded and lose lines, and the test once counted from them and waited for a number they could no
    // longer show.
    let finished = || github.state().finished.clone();
    let mut more = 0;
    wait_for(&pool, "every slot to take its turn under the cap", || {
        let finished = finished();
        // A runner is named after its pool, its class and its slot, with a few random characters behind.
        let mut slots: Vec<&str> = finished
            .iter()
            .filter_map(|name| name.rsplit('-').nth(1))
            .collect();
        slots.sort_unstable();
        slots.dedup();
        if slots == ["0", "1", "2", "3"] {
            return true;
        }
        if finished.len() == 8 + more {
            github.queue(&["arca"], &format!("more-{more}"), 0.2);
            more += 1;
        }
        false
    });
    wait_for(&pool, "the jobs that were given", || {
        finished().len() == 8 + more
    });
    // The pool counted every one of them, whatever its job files still hold.
    let done = format!(" jobs_done={} ", 8 + more);
    wait_for(&pool, "the pool's own count of the jobs", || {
        totals(&pool).contains(&done)
    });
    assert_eq!(github.state().live_max, 3);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn failures_are_counted_said_without_the_credential_and_paused_and_leftovers_are_cleaned() {
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");
    // A repository's pool, an App whose key was pasted on one line with its line breaks as the two characters \n, and
    // what an earlier controller left behind: a container, and runners GitHub still lists.
    let github = Github::start(&scratch, "/repos/example-org/example-repo");
    let key = github.app_key();
    for (id, name, status) in [
        (900, "pool1-abcd1234-small-0-deadbeef", "offline"),
        // Another pool: another name, the same name with another id, and a name this pool's name is the beginning of.
        (901, "another-pool-small-0-deadbeef", "offline"),
        (903, "pool1-ffffffff-small-0-deadbeef", "offline"),
        (904, "pool1-small-0-deadbeef", "offline"),
        (905, "pool1-abcd1234-small-0-deadbeef-and-more", "offline"),
        (902, "pool1-abcd1234-small-1-cafecafe", "online"),
    ] {
        github.state().runners.push(Runner {
            id,
            name: name.to_string(),
            labels: vec![],
            jit: format!("stale-{id}"),
            status,
            jobs: 0,
            done: false,
            deleted: false,
            connected: false,
            updated: false,
            persistent: false,
        });
    }
    let mut pool = Pool::new(
        &settings(
            json!([small(1)]),
            1,
            "https://github.com/example-org/example-repo/",
        ),
        64 * GIB,
        60 * GIB,
    );
    fs::create_dir_all(pool.dir.join("docker/containers/pool1-s0-run")).expect("a leftover");
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    // A key that is not the App's: GitHub refuses the signed token.
    let other = scratch.join("other.pem");
    run_ok(
        Command::new("openssl")
            .args(["genrsa", "-out"])
            .arg(&other)
            .arg("2048"),
    );
    let wrong = fs::read_to_string(&other).expect("the other key");
    pool.secret("GITHUB_APP_PRIVATE_KEY", &wrong);
    pool.start(&github);
    wait_for(&pool, "the refusal of the wrong key", || {
        pool.output().contains("GitHub sign-in failed: the App is not installed on https://github.com/example-org/example-repo, or its client ID or key is wrong: GitHub answered 401 (A JSON web token could not be decoded). Trying again in 1 seconds")
    });
    assert!(github.registrations().is_empty());

    // The right key, on one line. It is what service_secret_set and the next instance_start would write.
    pool.secret(
        "GITHUB_APP_PRIVATE_KEY",
        &key.trim_end().replace('\n', "\\n"),
    );
    wait_for(&pool, "a registered runner", || github.live().len() == 1);
    {
        let state = github.state();
        // The pause held: after each refusal the pool said one second, and it asked for its installation again no
        // sooner than that. It is read from when the requests came, so a slow machine cannot make it false: this was
        // once "not asked again within half a second", which a test that was kept waiting itself could fail.
        let refused = pool
            .output()
            .matches("GitHub sign-in failed: the App is not installed")
            .count();
        let asked: Vec<Instant> = state
            .seen
            .iter()
            .filter(|seen| seen.path.ends_with("/installation"))
            .map(|seen| seen.at)
            .collect();
        assert!(refused >= 1 && asked.len() > refused, "{refused} {asked:?}");
        assert!(
            asked[..=refused]
                .windows(2)
                .all(|pair| pair[1].duration_since(pair[0]) >= Duration::from_secs(1)),
            "{refused} {asked:?}"
        );
        let stale = |id: u64| {
            state
                .runners
                .iter()
                .find(|runner| runner.id == id)
                .unwrap()
                .deleted
        };
        assert!(stale(900), "this pool's offline runner is taken off GitHub");
        for other in [901, 903, 904, 905] {
            assert!(!stale(other), "another pool's runner is left ({other})");
        }
        assert!(!stale(902), "a runner that is online is left");
        assert_eq!(
            state
                .seen
                .iter()
                .filter(|seen| seen.method == "DELETE")
                .count(),
            1
        );
        assert!(state.seen.iter().any(|seen| seen.method == "DELETE"
            && seen.path == "/repos/example-org/example-repo/actions/runners/900"));
    }
    assert!(
        pool.read("docker/calls.log")
            .contains("rm -fv id-pool1-s0-run")
    );
    wait_for(&pool, "the failure in the totals", || {
        totals(&pool).contains("failures=")
    });
    assert!(!totals(&pool).contains("failures=0"));

    // A runner that goes away before it takes a job (GitHub removed its registration) is a failure of the pool, not
    // a job: it is counted, its slot is cleaned and a fresh runner takes its place.
    let gone = github.live()[0].clone();
    let failures_before = pool.output().matches(" failed: ").count();
    github
        .state()
        .runners
        .iter_mut()
        .find(|runner| runner.id == gone.id)
        .unwrap()
        .deleted = true;
    wait_for(&pool, "the lost runner said", || {
        pool.output()
            .contains("slot 0 (small) failed: its runner stopped (exit 1) before it took a job")
    });
    wait_for(&pool, "a fresh runner in its place", || {
        github.live().iter().any(|runner| runner.id != gone.id)
    });
    // That runner had its files layered and never reached a job. The pool cannot tell a runner GitHub removed from
    // one that could not start that way, so the next runners start with their image's own files, and it says so
    // once: one bad start never keeps the pool from running.
    assert_eq!(
        pool.output()
            .matches("A runner stopped before its first job with its files layered. Runners start with their image's own files from now on")
            .count(),
        1
    );
    let calls = pool.read("docker/calls.log");
    let last_runner = calls
        .lines()
        .rfind(|line| line.starts_with("run ") && line.contains(RUNNER_TAG))
        .expect("a runner");
    assert!(!last_runner.contains(":/home/runner "), "{last_runner}");
    let last_daemon = calls
        .lines()
        .rfind(|line| line.starts_with("run ") && line.contains(DOCKER_IMAGE))
        .expect("a daemon");
    assert!(
        last_daemon.contains("/externals:/home/runner/externals:ro"),
        "{last_daemon}"
    );
    // A pool for one repository has no runner group: it says whether the repository is private.
    assert!(pool.output().contains(
        "registering runners in one private repository (a repository has no runner groups)"
    ));
    assert_eq!(
        pool.output().matches(" failed: ").count(),
        failures_before + 1
    );
    assert_eq!(pool.jobs().len(), 0);
    // A job still runs after all of it.
    github.queue(&["arca"], "after the failures", 0.2);
    wait_for(&pool, "the job", || pool.jobs().len() == 1);
    assert_eq!(pool.jobs()[0][4], "after the failures");
    assert_eq!(pool.stop(), Some(0));

    let mut secrets = key_lines(&key);
    secrets.extend(key_lines(&wrong));
    {
        let state = github.state();
        secrets.extend(state.minted.iter().cloned());
        secrets.extend(state.jwts.iter().cloned());
        secrets.extend(
            state
                .runners
                .iter()
                .filter(|runner| runner.jit.starts_with("jitconfig"))
                .map(|runner| runner.jit.clone()),
        );
        // The refused token was signed and sent too.
        secrets.extend(
            state
                .seen
                .iter()
                .filter(|seen| seen.path.ends_with("/installation"))
                .filter_map(|seen| {
                    seen.authorization
                        .strip_prefix("Bearer ")
                        .map(str::to_string)
                }),
        );
    }
    no_credential(&pool, &secrets);
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn settings_that_cannot_be_used_are_said_in_words_and_nothing_is_registered() {
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let good = settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}"));
    let with = |key: &str, value: Value| {
        let mut settings = good.clone();
        settings[key] = value;
        settings
    };
    for (bad, why) in [
        (
            with("url", json!("github.com/example-org")),
            "settings: url must begin https://",
        ),
        (
            with("url", json!("https://github.com/")),
            "settings: url names an organisation",
        ),
        (
            with("url", json!("https://github.com/a/b/c")),
            "settings: url names an organisation",
        ),
        // The URL's host is where the credential goes: a plain host name, with nothing that could make another
        // host of it.
        (
            with(
                "url",
                json!("https://github.com@elsewhere.example/example-org"),
            ),
            "settings: url: its host must be a plain host name (letters, digits, dots and dashes), with no user, password, query or fragment",
        ),
        (
            with("url", json!("https://user:word@github.com/example-org")),
            "settings: url: its host must be a plain host name",
        ),
        (
            with(
                "url",
                json!("https://github.com#@elsewhere.example/example-org"),
            ),
            "settings: url: its host must be a plain host name",
        ),
        (
            with(
                "url",
                json!("https://github.com?x=elsewhere.example/example-org"),
            ),
            "settings: url: its host must be a plain host name",
        ),
        (
            with("url", json!("https://github.com:port/example-org")),
            "settings: url: its host must be a plain host name",
        ),
        (
            with("url", json!("https://.github.com/example-org")),
            "settings: url: its host must be a plain host name",
        ),
        // The credential goes to the API's host: github.com has one API, and another host is named on purpose.
        (
            with("apiUrl", json!("https://api.elsewhere.example")),
            "settings: apiUrl: the API of github.com is https://api.github.com and nothing else",
        ),
        (
            with("url", json!("https://git.example/example-org")),
            "settings: url is on git.example, not on github.com. For a GitHub Enterprise host, set enterprise to true",
        ),
        (
            {
                let mut settings = with("url", json!("https://git.example/example-org"));
                settings["enterprise"] = json!(true);
                settings["apiUrl"] = json!("http://git.example/api/v3");
                settings
            },
            "settings: apiUrl must begin https:// and be on git.example or api.git.example",
        ),
        (
            {
                let mut settings = with("url", json!("https://git.example/example-org"));
                settings["enterprise"] = json!(true);
                settings["apiUrl"] = json!("https://git.example.elsewhere.example/api/v3");
                settings
            },
            "settings: apiUrl must begin https:// and be on git.example or api.git.example",
        ),
        (
            with("maxSlots", json!("many")),
            "settings: runnerGroupId and maxSlots are whole numbers",
        ),
        (
            with("reserveMemory", json!("2 gigs")),
            "settings: reserveMemory, dockerCache and dependencyCache are sizes such as 4GiB",
        ),
        (
            with("runnerImage", Value::Null),
            "settings: runnerImage and dockerImage are required",
        ),
        // A size no arithmetic can hold, and a size of nothing. (A class larger than the memory there is for slots is
        // a warning, not a refusal: the other classes still run.)
        (
            with(
                "classes",
                json!([{ "name": "small", "labels": ["arca"], "cpu": 2, "memory": "8589934592GiB", "slots": 1 }]),
            ),
            "settings: class small needs a name",
        ),
        (
            with(
                "classes",
                json!([{ "name": "small", "labels": ["arca"], "cpu": 2, "memory": "0GiB", "slots": 1 }]),
            ),
            "settings: class small needs a name",
        ),
        (
            with(
                "classes",
                json!([{ "name": "small", "labels": ["arca"], "cpu": 2, "memory": "4GiB", "slots": "99999999999999999999" }]),
            ),
            "settings: class small needs a name",
        ),
        (
            with("maxSlots", json!("99999999999999999999")),
            "settings: runnerGroupId and maxSlots are whole numbers",
        ),
        (
            with("classes", json!([])),
            "settings: classes needs at least one class",
        ),
        (
            with(
                "classes",
                json!([{ "name": "small", "labels": ["has space"], "cpu": 2, "memory": "4GiB", "slots": 1 }]),
            ),
            "settings: class small needs a name",
        ),
        (
            with(
                "classes",
                json!([{ "name": "small", "labels": ["arca"], "cpu": 2, "memory": "lots", "slots": 1 }]),
            ),
            "settings: class small needs a name",
        ),
    ] {
        let mut pool = Pool::new(&bad, 64 * GIB, 60 * GIB);
        pool.secret("GITHUB_TOKEN", PAT);
        pool.start(&github);
        wait_for(&pool, why, || pool.output().contains(why));
        // Its next line, which is written a moment later: waited for, not read once.
        wait_for(&pool, "the line that says the pool does not start", || {
            pool.output()
                .contains("the pool does not start until its settings are right")
        });
        pool.stop();
    }
    assert!(github.state().seen.is_empty());
    // An enterprise host that is named as one is taken, with its API on the host itself.
    let mut enterprise = with("url", json!("https://git.example/example-org"));
    enterprise["enterprise"] = json!(true);
    enterprise["apiUrl"] = json!("https://api.git.example");
    let mut pool = Pool::new(&enterprise, 64 * GIB, 60 * GIB);
    pool.start(&github);
    wait_for(&pool, "the enterprise settings load", || {
        pool.output()
            .contains("pool pool1 id abcd1234 for https://git.example/example-org: 1 slots")
    });
    pool.stop();
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn the_shipped_template_is_a_virtual_machine_with_its_script_its_secrets_and_pins() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let template =
        arca::service::load_template(&dir, "github-runner-pool").expect("the template loads");
    assert!(template.is_vm());
    // The cloud variant of the public Debian 13 image: the one with cloud-init, which runs the first-boot script.
    assert_eq!(template.image, "images:debian/13/cloud");
    assert_eq!(template.digest, None);
    let limits = template.limits.as_ref().expect("limits");
    assert_eq!(
        (
            limits.cpu.as_deref(),
            limits.memory.as_deref(),
            template.root_size.as_deref()
        ),
        (Some("16"), Some("32GiB"), Some("200GiB"))
    );
    assert_eq!(
        template.secrets,
        [
            "GITHUB_APP_CLIENT_ID",
            "GITHUB_APP_PRIVATE_KEY",
            "GITHUB_TOKEN",
            "GITHUB_REGISTRATION_TOKEN"
        ]
    );
    assert!(template.ports.is_empty() && template.provides.is_none());
    // The first-boot script is the controller itself, and `arca templates install` ships both files.
    let script = arca::service::first_boot(&template, &dir)
        .expect("the script")
        .expect("some");
    assert!(script.starts_with("#!/bin/bash\n"));
    for name in ["github-runner-pool.json", "github-runner-pool.sh"] {
        assert!(
            arca::cmd_templates::SHIPPED
                .iter()
                .any(|(shipped, _)| *shipped == name)
        );
    }
    let settings = template.settings.as_ref().expect("settings");
    assert_eq!(settings["url"], "https://github.com/example-org");
    assert_eq!(settings["keepBetweenJobs"], false);
    let keeping =
        arca::service::create_settings(&template, Some(&json!({"keepBetweenJobs": true})))
            .expect("the pool can keep its caches when asked at create");
    assert_eq!(
        keeping.merged.expect("the settings")["keepBetweenJobs"],
        true
    );
    // What GitHub's ubuntu-latest has and the pinned runner image lacks (DEFAULT_PACKAGES). Node.js is not added: a
    // job sets up its own.
    assert_eq!(
        settings["aptPackages"],
        json!(DEFAULT_PACKAGES.split(' ').collect::<Vec<_>>())
    );
    // Both images are pinned by digest, and the description names the releases the digests are of.
    for key in ["runnerImage", "dockerImage"] {
        let image = settings[key].as_str().expect("an image");
        let (_, digest) = image.split_once("@sha256:").expect("a digest");
        assert!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "{image}"
        );
    }
    let description = template.description.as_deref().expect("a description");
    assert!(
        description.contains("actions/runner 2.338.2")
            && description.contains("docker 29.9.3-dind")
    );
    // The default slots fit the machine: the cap admits them all, their CPUs are the machine's 16, and their memory
    // fits what a 32GiB machine really has for slots once the reserve is kept back (27921MiB on the first pool).
    let bytes =
        |text: &Value| arca::service::size_bytes(text.as_str().expect("a size")).expect("bytes");
    let classes = settings["classes"].as_array().expect("classes");
    let (mut slots, mut cpus, mut memory) = (0, 0, 0);
    for class in classes {
        let count = class["slots"].as_u64().expect("slots");
        slots += count;
        cpus += count * class["cpu"].as_u64().expect("cpu");
        memory += u128::from(count) * bytes(&class["memory"]);
    }
    assert_eq!(slots, settings["maxSlots"].as_u64().expect("the cap"));
    assert_eq!(cpus, 16);
    assert_eq!(
        memory + bytes(&settings["reserveMemory"]),
        arca::service::size_bytes("30GiB").expect("bytes")
    );
    assert!(
        memory <= 27921 * (1 << 20),
        "the slots fit a real 32GiB machine"
    );
    assert_eq!(classes.len(), 2);
    assert_eq!(classes[1]["memory"], "9GiB");
    // The same settings start the controller: it reads them, makes its slices and waits for a credential.
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    // What such a machine reports: 27921MiB for slots after the 4GiB kept back.
    let mut pool = Pool::new(settings, (27921 + 4096) * (1 << 20), 30 * GIB);
    pool.start(&github);
    wait_for(&pool, "the shipped settings load", || {
        pool.output().contains("pool pool1 id abcd1234 for https://github.com/example-org: 4 slots in 2 classes, at most 4 at once, 27921 MiB of memory for slots")
    });
    wait_for(&pool, "the wait for a credential", || {
        pool.output().contains("waiting for a credential")
    });
    assert!(
        pool.read("units/arcapool-s3.slice")
            .contains("MemoryMax=9663676416\nMemorySwapMax=0\nCPUQuota=600%")
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// The first boot, as far as a test can take it: it cannot run apt or write under /etc, so a stand-in `apt-get`
/// "installs" and two declared programs stay missing. The first boot must then stop, name exactly those two, and say
/// so on the machine's console as well as on its own output.
#[test]
fn a_first_boot_names_the_commands_that_are_missing_on_the_console_and_installs_the_docker_command()
{
    // What a first boot on Debian 13 taught: docker.io is the daemon alone, and recommended packages are not
    // installed, so the package of each command has to be named.
    let packages = declared("POOL_PACKAGES");
    for (package, why) in [
        ("docker.io", "the Docker daemon"),
        (
            "docker-cli",
            "the docker command, which docker.io only recommends",
        ),
        ("jq", "jq"),
        ("curl", "curl"),
        ("openssl", "openssl"),
        (
            "ca-certificates",
            "the certificates curl checks GitHub with",
        ),
        ("util-linux", "flock"),
        ("hostname", "hostname"),
        ("lxcfs", "the slots' cgroup-aware proc files"),
    ] {
        assert!(
            packages.iter().any(|name| name == package),
            "the first boot installs {package} ({why}); it installs {packages:?}"
        );
    }
    let programs = declared("POOL_PROGRAMS");
    for program in ["docker", "jq", "curl", "openssl", "flock", "systemctl"] {
        assert!(programs.iter().any(|name| name == program), "{program}");
    }

    // The positive control of every other test in this file: bash does report a program it does not find.
    let scratch = scratch_dir();
    let record = scratch.join("not-found.log");
    let control = finish(
        Command::new(which("bash"))
            .arg("-c")
            .arg("no-such-program-of-this-test 2>/dev/null; true")
            .envs(report_missing_programs(&record)),
        "bash, asked for a program that does not exist,",
    );
    assert!(control.status.success());
    assert_eq!(
        fs::read_to_string(&record).unwrap_or_default(),
        "no-such-program-of-this-test\n"
    );

    let uid = finish(Command::new("id").arg("-u"), "id");
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        eprintln!(
            "as root the first boot is not run here: it would install itself on this machine"
        );
        let _ = fs::remove_dir_all(scratch);
        return;
    }
    let tools = scratch.join("tools");
    declared_programs(&tools, None, &["docker", "jq", "apt-get"]);
    executable(
        &tools.join("apt-get"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{}'\n",
            scratch.join("apt.log").display()
        ),
    );
    let console = scratch.join("console");
    let boot = finish(
        Command::new(tools.join("bash"))
            .arg(script())
            .env("PATH", &tools)
            .env("POOL_CONSOLE", &console),
        "the first boot",
    );
    let said = String::from_utf8_lossy(&boot.stdout).into_owned();
    let refusal = format!(
        "arca-runner-pool: first boot failed: these commands are missing after the install: docker jq. The packages \
         asked for were: {}. The package manager's own words are in /var/log/cloud-init-output.log inside the \
         machine. The machine has no pool; service_remove it and create it again once it can reach its package mirror\n",
        packages.join(" ")
    );
    assert_eq!(boot.status.code(), Some(1), "{said}");
    assert!(said.ends_with(&refusal), "{said}");
    assert!(!said.contains("first boot done"), "{said}");
    // The console has the first boot's own lines, all of them: that is what service_logs returns.
    assert_eq!(fs::read_to_string(&console).expect("the console"), said);
    assert!(
        said.starts_with(&format!(
            "arca-runner-pool: first boot: installing {}\n",
            packages.join(" ")
        )),
        "{said}"
    );
    // The install names every package and takes no recommended one.
    assert_eq!(
        fs::read_to_string(scratch.join("apt.log")).expect("apt-get's arguments"),
        format!(
            "update -q\ninstall -y -q --no-install-recommends {}\n",
            packages.join(" ")
        )
    );
    let _ = fs::remove_dir_all(scratch);
}

fn scratch_dir() -> PathBuf {
    bound_the_file();
    let scratch = std::env::temp_dir().join(format!(
        "arca-runner-pool-gh-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&scratch).expect("scratch");
    scratch
}

/// A pool of one small slot for the organisation, signed in with the token, with `change` applied to its settings.
fn one_slot_pool(github: &Github, change: impl FnOnce(&mut Value)) -> Pool {
    github.state().tokens.push(PAT.to_string());
    let mut settings = settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}"));
    change(&mut settings);
    let pool = Pool::new(&settings, 64 * GIB, 60 * GIB);
    pool.secret("GITHUB_TOKEN", PAT);
    pool
}

#[test]
fn job_cache_residue_is_cleared_on_every_slot_unless_keeping_is_enabled() {
    for (keep, over_budget, expected) in [
        (None, false, "0"),
        (Some(false), false, "0"),
        (Some(true), false, "4"),
        (Some(true), true, "0"),
    ] {
        let scratch = scratch_dir();
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        github.state().tokens.push(PAT.to_string());
        let labels = ["one", "two", "three", "four"];
        let classes: Vec<_> = labels
            .iter()
            .map(|label| class_of(label, "4GiB", 1))
            .collect();
        let mut settings = settings(json!(classes), 4, &format!("https://github.com/{ORG}"));
        if let Some(keep) = keep {
            settings["keepBetweenJobs"] = json!(keep);
        }
        if over_budget {
            settings["dockerCache"] = json!("4B");
            settings["dependencyCache"] = json!("4B");
        }
        let mut pool = Pool::new(&settings, 64 * GIB, 60 * GIB);
        pool.secret("GITHUB_TOKEN", PAT);
        for label in labels {
            github.queue(&[&format!("arca-{label}")], "write caches", 0.1);
        }
        pool.start(&github);
        wait_for(
            &pool,
            "a completed write and a replacement on every slot",
            || pool.jobs().len() == 4 && github.registrations().len() == 8,
        );
        let mut written_slots: Vec<_> = pool.jobs().into_iter().map(|job| job[1].clone()).collect();
        written_slots.sort();
        assert_eq!(written_slots, ["0", "1", "2", "3"]);
        for label in labels {
            github.queue(&[&format!("arca-{label}")], "read caches", 0.1);
        }
        wait_for(&pool, "the jobs on the replacement runners", || {
            pool.jobs().len() == 8
        });
        for slot in 0..4 {
            assert_eq!(
                pool.read(&format!("docker/pool1-s{slot}.residue")).trim(),
                expected,
                "slot {slot}, keepBetweenJobs={keep:?}, over_budget={over_budget}"
            );
        }
        assert_eq!(pool.stop(), Some(0));
        let _ = fs::remove_dir_all(scratch);
    }
}

#[test]
fn a_failed_job_cache_reset_blocks_registration_until_the_slot_is_clean() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    executable(
        &pool.dir.join("bin/rm"),
        &format!(
            "#!/bin/sh\nfor path do\n\
             case $path in */slots/0/docker)\n\
              if [ -e \"$FAKE_DOCKER_DIR/refuse-reset\" ] && [ -e \"$path/images/.job-marker\" ]; then exit 1; fi;;\n\
             esac\ndone\nexec '{}' \"$@\"\n",
            which("rm").display()
        ),
    );
    let refused = pool.dir.join("docker/refuse-reset");
    fs::write(&refused, "").expect("block removal of the Docker store after the first job");
    github.queue(&["arca"], "write caches", 0.1);
    pool.start(&github);
    let failure = "slot 0 (small) failed: the Docker store, tool cache or dependency cache could not be reset";
    wait_for(&pool, "the failed reap and a failed retry", || {
        pool.output().matches(failure).count() >= 2
    });
    assert_eq!(github.registrations().len(), 1);
    assert!(
        pool.dir
            .join("state/slots/0/docker/images/.job-marker")
            .is_file()
    );

    fs::remove_file(refused).expect("allow removal again");
    github.queue(&["arca"], "read caches", 0.1);
    wait_for(&pool, "the next job after recovery", || {
        pool.jobs().len() == 2
    });
    assert_eq!(pool.read("docker/pool1-s0.residue").trim(), "0");
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn the_default_runner_group_is_refused_and_a_dedicated_one_is_described() {
    let scratch = scratch_dir();
    // The shipped default, group 1: every repository the default group admits could send jobs to the pool.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |settings| settings["runnerGroupId"] = json!(1));
    pool.start(&github);
    let refusal = "the pool does not start on the organisation's default runner group (1 \"Default\"): every repository that group admits could send its jobs here, and a job here can reach the pool's GitHub credential. Create a runner group for this pool, limited to selected repositories and with public repositories off, and create the pool with its id as runnerGroupId. The organisation's runner groups are: 1 \"Default\" (the default group), 7 \"arca pool\"";
    wait_for(&pool, "the refusal of the default group", || {
        pool.output().contains(refusal)
    });
    // It is told again, so it stays on the console, and nothing is registered meanwhile.
    wait_for(&pool, "the refusal told again", || {
        pool.output().matches(refusal).count() >= 2
    });
    assert!(github.registrations().is_empty());
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // A group that does not exist names the ones that do, so the owner reads the right number from service_logs.
    let mut pool = one_slot_pool(&github, |settings| settings["runnerGroupId"] = json!(99));
    pool.start(&github);
    wait_for(&pool, "the unknown group", || {
        pool.output().contains("settings: runnerGroupId 99 is not a runner group of https://github.com/example-org. Its runner groups are: 1 \"Default\" (the default group), 7 \"arca pool\"")
    });
    assert!(github.registrations().is_empty());
    pool.stop();
    drop(pool);

    // The default group only when the settings say so in as many words, and then with a warning in every status.
    let mut pool = one_slot_pool(&github, |settings| {
        settings["runnerGroupId"] = json!(1);
        settings["allowDefaultRunnerGroup"] = json!(true);
    });
    pool.start(&github);
    wait_for(&pool, "a runner in the default group", || {
        github.live().len() == 1
    });
    wait_for(&pool, "the warning in the status", || {
        pool.read("logs/status.txt").contains("runner group 1 \"Default\", WARNING: open to every repository of the organisation (all), public repositories off, WARNING: the default group, allowed by allowDefaultRunnerGroup")
    });
    pool.stop();
    drop(pool);

    // A dedicated group that is wider than it should be is used, and said.
    github.state().groups.push(Group {
        id: 8,
        name: "wide",
        default: false,
        visibility: "all",
        public: true,
    });
    let mut pool = one_slot_pool(&github, |settings| settings["runnerGroupId"] = json!(8));
    pool.start(&github);
    wait_for(&pool, "the wide group described", || {
        pool.output().contains("registering runners in runner group 8 \"wide\", WARNING: open to every repository of the organisation (all), WARNING: public repositories admitted, so a pull request from anyone, once it is approved to run, runs code in this pool")
    });
    pool.stop();
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_runner_github_tells_to_update_updates_inside_its_container_and_then_takes_its_job() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().update_required = true;
    let mut pool = one_slot_pool(&github, |_| {});
    pool.start(&github);
    // The runner is told to update before anything else. It can: its tools are its image's own files, not a mount.
    let said = "slot 0: GitHub told this runner to update itself, because the pool's pinned runner is older than GitHub's newest. It updates inside its own container and then takes its job";
    wait_for(&pool, "the update said", || pool.output().contains(said));
    wait_for(&pool, "the updated runner idle", || {
        github.live().iter().any(|runner| runner.updated)
    });
    github.queue(&["arca"], "after the update", 0.2);
    wait_for(&pool, "the job", || pool.jobs().len() == 1);
    assert_eq!(pool.jobs()[0][4], "after the update");
    assert_eq!(pool.jobs()[0][5], "Succeeded");
    // The next fresh runner updates too, and each is said once and counted.
    wait_for(&pool, "the second runner updated", || {
        github
            .state()
            .runners
            .iter()
            .filter(|runner| runner.updated)
            .count()
            == 2
    });
    wait_for(&pool, "the updates in the totals", || {
        totals(&pool).contains("runner_updates=2")
    });
    assert_eq!(pool.output().matches(said).count(), 2);
    assert!(totals(&pool).contains("failures=0"), "{}", totals(&pool));
    // The runner and its daemon shared one copy of the runner's files, so the daemon saw the updated tools.
    let calls = pool.read("docker/calls.log");
    assert!(calls.contains("/slots/0/layer/home:/home/runner:ro "));
    assert!(calls.contains("/slots/0/layer/home:/home/runner "));
    // A runner that finished its update and then went away is not said to have died while updating.
    let updated = github
        .live()
        .into_iter()
        .find(|runner| runner.updated)
        .expect("the idle, updated runner");
    wait_for(&pool, "the update seen as finished", || {
        pool.read("run/slots/0").starts_with("idle")
    });
    github
        .state()
        .runners
        .iter_mut()
        .find(|runner| runner.id == updated.id)
        .unwrap()
        .deleted = true;
    wait_for(&pool, "the runner that went away after its update", || {
        pool.output().contains("slot 0 (small) failed: its runner stopped (exit 1) after it had updated itself, before it took a job")
    });
    assert!(!pool.output().contains("while it was updating itself"));
    // An updated runner that went away is no sign that layering failed.
    assert!(!pool.output().contains("with its files layered"));
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // An update that fails ends the runner before a job: a failure of the pool, said as what it is.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().update_required = true;
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("FAKE_UPDATE_FAILS", "1".to_string()));
    pool.start(&github);
    wait_for(&pool, "the failed update said", || {
        pool.output().contains("slot 0 (small) failed: its runner stopped (exit 1) while it was updating itself, before it took a job")
    });
    assert_eq!(pool.jobs().len(), 0);
    // The update replaces the runner's own files, and this runner had them layered: the next runners start with
    // their image's own files, said once, as after a mount that failed.
    wait_for(&pool, "the pool back to plain files", || {
        pool.output().contains("A runner stopped while it was updating itself with its files layered. Runners start with their image's own files from now on")
    });
    wait_for(&pool, "a runner without the layer", || {
        pool.read("docker/calls.log")
            .lines()
            .rfind(|line| line.starts_with("run ") && line.contains(RUNNER_TAG))
            .is_some_and(|run| !run.contains(":/home/runner "))
    });
    assert_eq!(pool.output().matches("with its files layered").count(), 1);
    pool.stop();
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn an_idle_runner_older_than_its_token_is_still_taken_off_github_when_the_pool_stops() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let key = github.app_key();
    // Installation tokens that GitHub takes for two seconds, and a controller that uses one for one.
    github.state().token_life = Some(Duration::from_secs(2));
    let mut pool = Pool::new(
        &settings(json!([small(2)]), 2, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    pool.env.push(("POOL_TOKEN_TTL", "1".to_string()));
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    pool.secret("GITHUB_APP_PRIVATE_KEY", &key);
    pool.start(&github);
    wait_for(&pool, "two idle runners", || github.live().len() == 2);
    let idle: Vec<u64> = github.live().iter().map(|runner| runner.id).collect();
    let minted = github.state().minted.len();
    // The runners wait longer than the token they were registered with lasts.
    std::thread::sleep(Duration::from_millis(2600));
    assert_eq!(pool.stop(), Some(0));
    let state = github.state();
    for id in idle {
        assert!(
            state
                .runners
                .iter()
                .any(|runner| runner.id == id && runner.deleted),
            "runner {id} was left on GitHub"
        );
    }
    assert!(
        state.minted.len() > minted,
        "a fresh token was made for the removal"
    );
    // No request was refused for an old token.
    assert!(pool.output().ends_with("arca-runner-pool: stopped\n"));
    drop(state);
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn the_runner_group_is_read_again_and_one_that_becomes_refused_holds_new_slots() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    // An answer that does not say whether the group is the default one is no ground to start on.
    github.state().group_without_default = true;
    let mut pool = one_slot_pool(&github, |_| {});
    pool.start(&github);
    wait_for(&pool, "the answer without a default field refused", || {
        pool.output().contains("GitHub's answer for runner group 7 does not name that group or does not say whether it is the default one")
    });
    assert!(github.registrations().is_empty());
    // With a whole answer the pool starts.
    github.state().group_without_default = false;
    wait_for(&pool, "a runner once the answer is whole", || {
        github.live().len() == 1
    });

    // Later the group is opened to public repositories on GitHub: the next status says so.
    github.state().groups[1].public = true;
    wait_for(&pool, "the warning after the group changed", || {
        pool.read("logs/status.txt").contains("runner group 7 \"arca pool\", selected repositories only, WARNING: public repositories admitted, so a pull request from anyone, once it is approved to run, runs code in this pool")
    });
    // Later still it is made the organisation's default group: no new slot starts, and the pool says why.
    github.state().groups[1].default = true;
    wait_for(&pool, "the refusal after the group changed", || {
        pool.output().contains(
            "the pool does not start on the organisation's default runner group (7 \"arca pool\")",
        )
    });
    let registered = github.registrations().len();
    // The runner that waits is left; its job runs, and no runner takes its place while the group is refused.
    github.queue(&["arca"], "the last job", 0.2);
    wait_for(&pool, "the job of the runner that was waiting", || {
        pool.jobs().len() == 1
    });
    wait_for(&pool, "the slot held", || {
        let status = pool.read("logs/status.txt");
        status.contains("queued (held: its runner group is refused now (see the pool line))")
            && status.contains(
                "REFUSED: runner group 7 \"arca pool\" is the organisation's default group",
            )
    });
    assert_eq!(github.registrations().len(), registered);
    // Put right on GitHub, the pool goes on by itself.
    github.state().groups[1].default = false;
    wait_for(&pool, "a new runner once the group is put right", || {
        github.registrations().len() > registered
    });
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_pool_for_a_public_repository_says_so_in_every_status() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, "/repos/example-org/example-repo");
    github.state().repo_public = true;
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(
            json!([small(1)]),
            1,
            "https://github.com/example-org/example-repo",
        ),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    let warning = "one repository, WARNING: it is public, so a pull request from anyone, once it is approved to run, runs code in this pool";
    wait_for(&pool, "the warning at the start", || {
        pool.output()
            .contains(&format!("registering runners in {warning}"))
    });
    wait_for(&pool, "the warning in the status", || {
        pool.read("logs/status.txt").contains(warning)
    });
    // A repository's runners are registered with GitHub's fixed group number, whatever the settings say.
    wait_for(&pool, "a runner", || github.live().len() == 1);
    let asked: Value = serde_json::from_str(&github.registrations()[0].body).expect("the request");
    assert_eq!(asked["runner_group_id"], 1);
    // Made private on GitHub, the next read says so.
    github.state().repo_public = false;
    wait_for(&pool, "the status after it is made private", || {
        pool.read("logs/status.txt")
            .contains("one private repository")
    });
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_machine_that_cannot_layer_starts_runners_with_their_images_own_files() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().update_required = true;
    let mut pool = one_slot_pool(&github, |_| {});
    fs::write(pool.dir.join("no-overlay"), "").expect("the switch");
    pool.start(&github);
    wait_for(&pool, "the fallback said", || {
        pool.output().contains("The runner's files could not be layered on this machine (overlay mount). Runners start with their image's own files from now on; after a runner updates itself, a job that runs in a container (container:) still gets the pinned release's bundled tools")
    });
    // The runner still updates itself (its tools are its image's own files, not a mount) and takes its job.
    wait_for(&pool, "the updated runner idle", || {
        github.live().iter().any(|runner| runner.updated)
    });
    github.queue(&["arca"], "a job without layering", 0.2);
    wait_for(&pool, "the job", || pool.jobs().len() == 1);
    wait_for(&pool, "a second runner", || {
        github.state().runners.len() >= 2
    });
    assert_eq!(pool.stop(), Some(0));
    // The mount was tried once and said once; every runner had no home mount and every daemon the pinned tools.
    assert_eq!(pool.read("mount.log").lines().count(), 1);
    assert_eq!(pool.output().matches("could not be layered").count(), 1);
    let calls = pool.read("docker/calls.log");
    for run in calls.lines().filter(|line| line.starts_with("run ")) {
        let daemon = run.contains(DOCKER_IMAGE);
        assert!(!run.contains(":/home/runner "), "{run}");
        assert!(!run.contains(":/home/runner:ro"), "{run}");
        assert_eq!(
            run.contains("/externals:/home/runner/externals:ro"),
            daemon,
            "{run}"
        );
    }
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_running_job_is_shown_as_busy_and_is_timed_from_when_it_began() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    // The runner waits a while before a job comes: that wait is no part of the job.
    std::thread::sleep(Duration::from_millis(3200));
    github.queue(&["arca"], "a long test", 2.0);
    // While the job runs, the slot is busy and names it, and the totals count it.
    wait_for(&pool, "the slot shown as busy", || {
        let state = pool.read("run/slots/0");
        state.starts_with("busy\t") && state.contains("job \"a long test\"")
    });
    wait_for(&pool, "the busy slot in the totals", || {
        totals(&pool).contains("busy=1 idle=0")
    });
    assert!(
        pool.read("logs/status.txt").contains("busy")
            && pool.read("logs/status.txt").contains("job \"a long test\""),
        "{}",
        pool.read("logs/status.txt")
    );
    wait_for(&pool, "the job", || pool.jobs().len() == 1);
    // Timed from the runner's own "Running job" line: about two seconds, not the five since the runner started.
    let seconds: u64 = pool.jobs()[0][6].parse().expect("seconds");
    assert!((1..=3).contains(&seconds), "{seconds}");
    // A job whose name holds a time and the runner's own words cannot set when it began: only the time the line
    // starts with is read. The name is kept as the runner printed it.
    let sneaky = "sneaky 2001-01-01 00:00:00Z: Running job: other";
    wait_for(&pool, "a fresh runner", || github.live().len() == 1);
    github.queue(&["arca"], sneaky, 1.0);
    wait_for(&pool, "the second job", || pool.jobs().len() == 2);
    let second = &pool.jobs()[1];
    assert_eq!(second[4], sneaky);
    let seconds: u64 = second[6].parse().expect("seconds");
    assert!(seconds <= 3, "{seconds}");
    assert_eq!(pool.stop(), Some(0));
    // The pool never asks Docker for a runner's processes: it reads the runner's own lines.
    assert!(
        !pool
            .read("docker/calls.log")
            .lines()
            .any(|call| call.starts_with("top "))
    );
    let _ = fs::remove_dir_all(scratch);
}

/// A pool whose pauses after a refusal are five minutes, as the shipped ones are: a controller that does not obey a stop
/// then passes the bound `stop` gives it, and one that obeys is not slowed.
fn long_pauses(pool: &mut Pool) {
    for name in ["POOL_BACKOFF_MAX", "POOL_REFUSE_EVERY"] {
        pool.env.push((name, "300".to_string()));
    }
}

/// A private key that is nobody's App's: GitHub refuses what it signs.
fn another_key(scratch: &Path) -> String {
    let other = scratch.join("other.pem");
    run_ok(
        Command::new("openssl")
            .args(["genrsa", "-out"])
            .arg(&other)
            .arg("2048"),
    );
    fs::read_to_string(&other).expect("the other key")
}

/// A pool signed in as the App, whose installation token is used once: the controller asks for its installation again
/// every time it needs a token, and GitHub keeps each of those requests until the test lets it go. The start is let
/// through; what comes back is a controller whose second sign-in, the one before the runner group is read, waits.
fn pool_whose_second_sign_in_waits(github: &Github) -> Pool {
    let key = github.app_key();
    github.state().hold = Some("/installation");
    let mut pool = Pool::new(
        &settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    long_pauses(&mut pool);
    pool.env.push(("POOL_TOKEN_TTL", "0".to_string()));
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    pool.secret("GITHUB_APP_PRIVATE_KEY", &key);
    pool.start(github);
    wait_for(&pool, "the first sign-in", || github.held() == 1);
    github.let_go();
    wait_for(&pool, "the sign-in before the runner group", || {
        github.held() == 2
    });
    // GitHub takes the App's key no longer: this sign-in fails.
    github.state().public_key = None;
    pool
}

/// A stop sent while the controller pauses ends the pause, and the controller then begins nothing: GitHub is not asked
/// again and no image is pulled again. Every loop of the start that pauses is stopped here, in its pause.
#[test]
fn a_stop_during_a_pause_of_the_start_ends_it_and_nothing_is_begun_after() {
    let scratch = scratch_dir();
    let good = settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}"));

    // Settings that cannot be used: the controller stays up five minutes at a time, to keep the reason on the console.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut bad = good.clone();
    bad["url"] = json!("github.com/example-org");
    let mut pool = Pool::new(&bad, 64 * GIB, 60 * GIB);
    pool.start(&github);
    wait_for(&pool, "the settings refused", || {
        pool.output()
            .contains("the pool does not start until its settings are right")
    });
    assert_eq!(pool.stop(), Some(1));
    drop(pool);

    // No credential yet: it looks again every five seconds.
    let mut pool = Pool::new(&good, 64 * GIB, 60 * GIB);
    pool.start(&github);
    wait_for(&pool, "the wait for a credential", || {
        pool.output().contains("waiting for a credential")
    });
    assert_eq!(pool.stop(), Some(0));
    assert!(github.state().seen.is_empty());
    drop(pool);

    // An image that cannot be pulled: thirty seconds, and no pull after the stop.
    let mut pool = one_slot_pool(&github, |_| {});
    fs::write(pool.dir.join("docker/no-images"), "").expect("no images");
    pool.start(&github);
    wait_for(&pool, "the pull that failed", || {
        pool.output()
            .contains("could not be pulled; trying again in 30 seconds")
    });
    let calls = pool.read("docker/calls.log");
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(pool.read("docker/calls.log"), calls);
    assert!(github.state().seen.is_empty());
    drop(pool);

    // A sign-in GitHub refuses: the pool pauses, and after the stop it does not sign in once more.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.app_key();
    let mut pool = Pool::new(&good, 64 * GIB, 60 * GIB);
    long_pauses(&mut pool);
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    pool.secret("GITHUB_APP_PRIVATE_KEY", &another_key(&scratch));
    pool.start(&github);
    wait_for(&pool, "the sign-in refused", || {
        pool.output().contains("Trying again in 5 seconds")
    });
    let asked = github.state().seen.len();
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(github.state().seen.len(), asked);
    drop(pool);

    // A runner group the pool refuses: told again every five minutes.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |settings| settings["runnerGroupId"] = json!(1));
    long_pauses(&mut pool);
    pool.start(&github);
    wait_for(&pool, "the group refused", || {
        pool.output()
            .contains("the pool does not start on the organisation's default runner group")
    });
    let asked = github.state().seen.len();
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(github.state().seen.len(), asked);
    drop(pool);

    // A sign-in that fails once the pool had signed in, before the runner group is read: five minutes.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = pool_whose_second_sign_in_waits(&github);
    github.let_go();
    wait_for(&pool, "the second sign-in refused", || {
        pool.output().contains("Trying again in 300 seconds")
    });
    let asked = github.state().seen.len();
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(github.state().seen.len(), asked);
    github.release();
    let _ = fs::remove_dir_all(scratch);
}

/// A stop sent while the controller waits for GitHub's answer is read when the answer is there, and the pause that
/// would follow is not begun: a pool that paused its five minutes then, as it once did, passes the bound of the stop.
/// GitHub keeps the request until the signal has been sent, so the signal finds the controller's curl running.
#[test]
fn a_stop_while_github_is_asked_is_obeyed_when_the_answer_comes_and_no_pause_follows() {
    let scratch = scratch_dir();
    let good = settings(json!([small(1)]), 1, &format!("https://github.com/{ORG}"));

    // The first sign-in, which GitHub refuses.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.app_key();
    github.state().hold = Some("/installation");
    let mut pool = Pool::new(&good, 64 * GIB, 60 * GIB);
    long_pauses(&mut pool);
    pool.secret("GITHUB_APP_CLIENT_ID", CLIENT_ID);
    pool.secret("GITHUB_APP_PRIVATE_KEY", &another_key(&scratch));
    pool.start(&github);
    wait_for(&pool, "the sign-in on its way", || github.held() == 1);
    let sent = pool.term();
    github.release();
    assert_eq!(pool.stopped(sent), Some(0));
    assert!(!pool.output().contains("Trying again"), "{}", pool.output());
    assert_eq!(github.state().seen.len(), 1);
    drop(pool);

    // The runner group, which the pool refuses: the refusal is not told, since nobody waits for it now.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().hold = Some("/runner-groups/1");
    let mut pool = one_slot_pool(&github, |settings| settings["runnerGroupId"] = json!(1));
    long_pauses(&mut pool);
    pool.start(&github);
    wait_for(&pool, "the runner group asked for", || github.held() == 1);
    let sent = pool.term();
    github.release();
    assert_eq!(pool.stopped(sent), Some(0));
    assert!(
        !pool.output().contains("the pool does not start on"),
        "{}",
        pool.output()
    );
    assert!(github.registrations().is_empty());
    drop(pool);

    // The sign-in before the runner group is read, which fails.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = pool_whose_second_sign_in_waits(&github);
    let sent = pool.term();
    github.release();
    assert_eq!(pool.stopped(sent), Some(0));
    assert!(!pool.output().contains("Trying again"), "{}", pool.output());
    drop(pool);

    // The pool at work: a pass that reads the runner group again, and five minutes until the next pass. The requests
    // of the start are let through one by one; the first one after the pool says it registers runners is the pass's.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().hold = Some("/runner-groups/7");
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("POOL_TICK", "300".to_string()));
    pool.env.push(("POOL_GROUP_EVERY", "0".to_string()));
    pool.start(&github);
    let mut start = 0;
    wait_for(&pool, "the start", || {
        // Counted before the output is read: a request counted here came before whatever the output lacks.
        let held = github.held();
        if pool.output().contains("registering runners in") {
            return true;
        }
        start = held;
        github.let_go();
        false
    });
    wait_for(&pool, "the pass that reads the runner group", || {
        github.held() > start
    });
    let sent = pool.term();
    github.release();
    assert_eq!(pool.stopped(sent), Some(0));
    assert!(pool.output().ends_with("arca-runner-pool: stopped\n"));
    assert_eq!(pool.containers(), Vec::<String>::new());
    let _ = fs::remove_dir_all(scratch);
}

/// A slot that pauses between two looks at its runner obeys the stop as the controller does: its runner is taken off
/// GitHub and its containers are removed, though the next look was five minutes away.
#[test]
fn a_stop_ends_the_pause_of_the_pool_at_work_and_of_its_slots() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("POOL_TICK", "300".to_string()));
    pool.env.push(("POOL_POLL", "300".to_string()));
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    wait_for(&pool, "the slot shown as idle", || {
        pool.read("run/slots/0").starts_with("idle\t")
    });
    assert_eq!(pool.stop(), Some(0));
    assert!(pool.output().ends_with("arca-runner-pool: stopped\n"));
    assert_eq!(pool.containers(), Vec::<String>::new());
    assert!(github.live().is_empty());
    assert!(github.state().runners.iter().all(|runner| runner.deleted));
    let _ = fs::remove_dir_all(scratch);
}

/// A stop that comes in a pass before the slots are looked at starts none: no runner is registered on GitHub and no
/// container is started, where a slot was once begun and then told to stop. The pass's look at the backoff file, which
/// comes before the slots, is kept by a stand-in `cat` until the signal has been sent.
#[test]
fn a_stop_that_comes_before_the_slots_are_looked_at_starts_none() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    let (hold, held, ran_out) = (
        pool.dir.join("cat-hold"),
        pool.dir.join("cat-held"),
        pool.dir.join("cat-ran-out"),
    );
    fs::write(&hold, "").expect("the hold");
    // At most 25 seconds, and said when it ran out: the test was too slow then, not the pool.
    executable(
        &pool.dir.join("bin/cat"),
        &format!(
            "#!/bin/sh\ncase \"${{1-}}\" in */backoff-until)\n  if [ -e '{0}' ]; then\n    : >'{1}'\n    n=0\n    \
             while [ -e '{0}' ]; do\n      [ \"$n\" -lt 500 ] || {{ : >'{2}'; break; }}\n      sleep 0.05\n      \
             n=$((n + 1))\n    done\n  fi\n  ;;\nesac\nexec '{3}' \"$@\"\n",
            hold.display(),
            held.display(),
            ran_out.display(),
            which("cat").display()
        ),
    );
    pool.start(&github);
    wait_for(&pool, "the pass's look at the backoff file", || {
        held.exists()
    });
    let sent = pool.term();
    fs::remove_file(&hold).expect("the hold");
    assert_eq!(pool.stopped(sent), Some(0));
    assert!(
        !ran_out.exists(),
        "the look at the backoff file was held for 25 seconds before the test went on: this test was too slow, the \
         pool was not"
    );
    assert!(pool.output().ends_with("arca-runner-pool: stopped\n"));
    assert!(github.registrations().is_empty());
    assert!(
        !pool
            .read("docker/calls.log")
            .lines()
            .any(|call| call.starts_with("run ")),
        "{}",
        pool.read("docker/calls.log")
    );
    let _ = fs::remove_dir_all(scratch);
}

/// Under the cap, the slots of one class take the places in a round: the place a finished job frees goes to the slot
/// that comes next in the round, not back to the slot that has just ended. Three classes with labels of their own,
/// the third with two slots, and three places: a job can be sent to the third class's one runner, so the order is
/// forced and not hoped for. (Round-robin is not "the one that waited longest": the round starts after the slot
/// admitted last, wherever that is.)
///
/// The pass that hands out places once moved its own starting point while it walked. It then left slots out: the
/// fourth slot was not looked at in the first pass at all, and when the third slot's job ended, the third slot took
/// its place again and the fourth went on waiting.
#[test]
fn the_place_a_finished_job_frees_goes_round_robin_to_the_next_slot_of_its_class() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let class = |name: &str, slots: u64| {
        json!({ "name": name, "labels": ["self-hosted", "linux", "x64", format!("arca-{name}")],
            "cpu": 2, "memory": "4GiB", "slots": slots })
    };
    let mut pool = Pool::new(
        &settings(
            json!([class("a", 1), class("b", 1), class("c", 2)]),
            3,
            &format!("https://github.com/{ORG}"),
        ),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    // The slots of the runners that wait for a job or run one, read from their names.
    let live_slots = || {
        let mut slots: Vec<String> = github
            .live()
            .iter()
            .filter_map(|runner| runner.name.rsplit('-').nth(1).map(str::to_string))
            .collect();
        slots.sort();
        slots
    };
    wait_for(&pool, "three idle runners", || github.live().len() == 3);
    assert_eq!(live_slots(), ["0", "1", "2"]);
    let waits = "arca-runner-pool: slot 3 c 4096MiB/2cpu queued (waiting for a place: 3 slots is the cap)\n";
    wait_for(&pool, "the status of the slot that waits", || {
        pool.read("logs/status.txt").contains(waits)
    });
    // What the pool has said while no job had come: read at the end, for how the fourth slot was shown.
    let before_any_job = pool.output();

    // A job for the third class, whose one runner is the third slot's: that slot is the one that ends.
    github.queue(&["arca-c"], "for the third", 0.2);
    wait_for(&pool, "the third slot's job", || {
        github.state().finished.len() == 1
    });
    wait_for(&pool, "three runners again", || github.live().len() == 3);
    // The place went to the next slot of the round; the one that ended waits now.
    assert_eq!(live_slots(), ["0", "1", "3"], "{}", pool.output());
    wait_for(&pool, "the third slot waiting in its turn", || {
        pool.read("logs/status.txt")
            .contains("arca-runner-pool: slot 2 c 4096MiB/2cpu queued (waiting for a place: 3 slots is the cap)\n")
    });

    // And the next job for the class is taken at once, by the fourth slot's runner.
    github.queue(&["arca-c"], "for the one that waited", 0.2);
    wait_for(&pool, "the fourth slot's job", || {
        github.state().finished.len() == 2
    });
    wait_for(&pool, "both jobs in the pool's record", || {
        pool.jobs().len() == 2
    });
    let ran: Vec<(String, String)> = pool
        .jobs()
        .iter()
        .map(|job| (job[1].clone(), job[4].clone()))
        .collect();
    assert_eq!(
        ran,
        [
            ("2".to_string(), "for the third".to_string()),
            ("3".to_string(), "for the one that waited".to_string())
        ]
    );
    assert_eq!(github.state().live_max, 3);
    // Every slot is looked at in every pass: before any job, the fourth slot said what it waited for from the
    // first status on, and was never shown as merely not started. (A slot that has just been given a place may be
    // shown so for a moment; the fourth had none yet.)
    assert!(
        !before_any_job.contains("slot 3 c 4096MiB/2cpu queued (waiting to start)"),
        "{before_any_job}"
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

// ---------------------------------------------------------------------------------------------------------------------
// A place for every class
// ---------------------------------------------------------------------------------------------------------------------

/// A class called `name` whose jobs ask for the label `arca-<name>`.
fn class_of(name: &str, memory: &str, slots: u64) -> Value {
    json!({ "name": name, "labels": ["self-hosted", "linux", "x64", format!("arca-{name}")],
        "cpu": 2, "memory": memory, "slots": slots })
}

/// The slots of the runners that wait for a job or run one, read from their names.
fn live_slots(github: &Github) -> Vec<String> {
    let mut slots: Vec<String> = github
        .live()
        .iter()
        .filter_map(|runner| runner.name.rsplit('-').nth(1).map(str::to_string))
        .collect();
    slots.sort();
    slots
}

/// How many runners of `class` wait for a job or run one.
fn live_of(github: &Github, class: &str) -> usize {
    github
        .live()
        .iter()
        .filter(|runner| runner.name.contains(&format!("-{class}-")))
        .count()
}

/// A pool whose class `large` has no runner while every place is held: `others` and one large slot of 8GiB, on a
/// machine that has 6GiB free while the places are handed out. That is memory for one small slot in a pass and never
/// for the large one, so the other classes take every place, one in a pass, and the large class is left with none.
/// When it returns, `cap` runners wait for a job and the pool has said why none of them is retired yet: the large
/// slot would still lack its memory. `pool.memory(64 * GIB, 60 * GIB)` then leaves the place as the one thing it lacks.
fn pool_whose_large_class_has_no_place(github: &Github, others: &[Value], cap: u64) -> Pool {
    pool_whose_large_class_has_no_place_with(github, others, cap, &[])
}

/// The same, with more environment for the controller and the stand-ins.
fn pool_whose_large_class_has_no_place_with(
    github: &Github,
    others: &[Value],
    cap: u64,
    env: &[(&'static str, &str)],
) -> Pool {
    let mut classes = others.to_vec();
    classes.push(class_of("large", "8GiB", 1));
    let mut pool = Pool::new(
        &settings(json!(classes), cap, &format!("https://github.com/{ORG}")),
        64 * GIB,
        6 * GIB,
    );
    pool.env
        .extend(env.iter().map(|(key, value)| (*key, value.to_string())));
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(github);
    wait_for(&pool, "every place held by a runner that waits", || {
        totals(&pool).contains(&format!(" idle={cap} "))
    });
    assert_eq!(live_of(github, "large"), 0);
    let memory = format!(
        "arca-runner-pool: WARNING: class large: no runner, and every place under the cap of {cap} is held. No idle \
         runner is retired for class large: its slot of 8192 MiB would still not have its memory. A place is not memory\n"
    );
    wait_for(
        &pool,
        "the status that says the large class lacks memory too",
        || pool.read("logs/status.txt").contains(&memory),
    );
    assert!(github.deletes().is_empty(), "{}", pool.output());
    pool
}

/// The cap is never below the number of classes: with fewer places than classes one class would have no runner. The
/// pool refuses it at its start with both numbers and what to set. A pool of one class is not asked: its cap of
/// nothing is one place, as it always was.
#[test]
fn a_cap_below_the_number_of_classes_is_refused_with_both_numbers_and_what_to_set() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let three = json!([
        class_of("a", "4GiB", 1),
        class_of("b", "4GiB", 2),
        class_of("c", "4GiB", 1)
    ]);
    let mut pool = Pool::new(
        &settings(three.clone(), 2, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    let refusal = "arca-runner-pool: settings: maxSlots is 2 and classes names 3 classes. Every class is kept one \
                   place under the cap, so maxSlots is never below the number of classes: with 2 places, 1 of the 3 \
                   classes would have no runner and their jobs would wait for ever. Set maxSlots to 3 or more, or \
                   name fewer classes\n";
    wait_for(&pool, "the refusal", || pool.output().contains(refusal));
    wait_for(&pool, "the line that says the pool does not start", || {
        pool.output()
            .contains("the pool does not start until its settings are right")
    });
    assert!(github.state().seen.is_empty());
    assert_eq!(pool.stop(), Some(1));
    drop(pool);

    // As many places as classes is enough.
    let mut pool = Pool::new(
        &settings(three, 3, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "one runner of each class", || {
        github.live().len() == 3
    });
    assert_eq!(live_slots(&github), ["0", "1", "3"]);
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // One class and a cap of nothing: one place, and no word about classes.
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(json!([small(2)]), 0, &format!("https://github.com/{ORG}")),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "the one runner", || github.live().len() == 1);
    wait_for(&pool, "the status with the cap", || {
        totals(&pool).contains(" slots_cap=1")
    });
    assert!(
        !pool.output().contains("every class") && !pool.output().contains("no runner"),
        "{}",
        pool.output()
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A free place goes to the class that has the fewest runners: every class has one before any has two, and the
/// place a class's only runner frees goes back to that class, past a slot of another class that has waited longer.
/// The pool says at its start and in every status what the cap is and what it is not.
#[test]
fn a_free_place_goes_to_the_class_with_the_fewest_runners() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = Pool::new(
        &settings(
            json!([class_of("a", "4GiB", 3), class_of("b", "4GiB", 1)]),
            3,
            &format!("https://github.com/{ORG}"),
        ),
        64 * GIB,
        60 * GIB,
    );
    pool.secret("GITHUB_TOKEN", PAT);
    pool.start(&github);
    wait_for(&pool, "three idle runners", || github.live().len() == 3);
    // Round-robin alone gave the three places to the first three slots, all of the first class.
    assert_eq!(live_slots(&github), ["0", "1", "3"], "{}", pool.output());
    let waits = "arca-runner-pool: slot 2 a 4096MiB/2cpu queued (waiting for a place: 3 slots is the cap)\n";
    let cap = "arca-runner-pool: every class is kept one place under the cap of 3: a free place goes to the class \
               with the fewest runners, and when a class has none and every place is held, one runner that waits for \
               a job is retired for it, of the class that holds the most. The cap counts registered runners, not \
               running jobs: a registered runner cannot be told to wait and one that has a job is never retired, so \
               a class can wait until a job ends; and a place is not memory\n";
    wait_for(
        &pool,
        "the status of the slot that waits, and of the cap",
        || {
            let status = pool.read("logs/status.txt");
            status.contains(waits) && status.contains(cap)
        },
    );
    assert!(pool.output().matches(cap).count() >= 2, "{}", pool.output());

    // The second class's only runner takes a job and ends. Its place goes back to its class.
    github.queue(&["arca-b"], "for the second class", 0.2);
    wait_for(&pool, "the job", || github.state().finished.len() == 1);
    wait_for(&pool, "three runners again", || github.live().len() == 3);
    assert_eq!(live_slots(&github), ["0", "1", "3"], "{}", pool.output());
    github.queue(&["arca-b"], "for the second class again", 0.2);
    wait_for(&pool, "the second job", || {
        github.state().finished.len() == 2
    });
    assert_eq!(github.state().live_max, 3);
    // No class was ever without a runner while every place was held, so no runner was asked to give its place up.
    assert!(github.deletes().is_empty(), "{}", pool.output());
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A class has no runner and every place is held by runners that wait for a job: one of them gives its place up, of
/// the class that holds the most, and the class that had none gets it. One runner, and only once the place is the one
/// thing the class lacks.
#[test]
fn a_class_without_a_runner_gets_the_place_of_one_idle_runner_of_the_class_that_holds_the_most() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    // The class that holds the most is not the one named first. Removing a container takes half a second here, as
    // it takes time on a real machine: the retired slot is still cleaning up while the controller makes its next
    // passes, with the class still without a runner, and no second runner may be asked meanwhile.
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("other", "4GiB", 2), class_of("small", "4GiB", 3)],
        5,
        &[("FAKE_RM_SECONDS", "0.5")],
    );
    assert_eq!(live_of(&github, "other"), 2);
    assert_eq!(live_of(&github, "small"), 3);

    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    let retired = "arca-runner-pool: slot 2 (small): its idle runner is retired and its place goes to class large, \
                   which had no runner while every place under the cap of 5 was held\n";
    assert!(pool.output().contains(retired), "{}", pool.output());
    assert_eq!(live_of(&github, "other"), 2);
    assert_eq!(live_of(&github, "small"), 2);
    // GitHub was asked to take one runner off, the one of the third slot, and took it off.
    let gone: Vec<String> = github
        .state()
        .runners
        .iter()
        .filter(|runner| runner.deleted)
        .map(|runner| runner.name.clone())
        .collect();
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(
        gone[0].starts_with(&format!("pool1-{POOL_ID}-small-2-")),
        "{gone:?}"
    );
    // Its containers are gone, and it was no failure of the pool.
    wait_for(&pool, "the retired slot's containers gone", || {
        !pool
            .containers()
            .iter()
            .any(|name| name.starts_with("pool1-s2-"))
    });
    // The class takes its job now, and nothing more is said or done about places.
    github.queue(&["arca-large"], "for the large class", 0.2);
    wait_for(&pool, "the large class's job", || {
        github.state().finished.len() == 1
    });
    wait_for(&pool, "a status without a class that waits", || {
        let status = pool.read("logs/status.txt");
        status.contains(" jobs_done=1 ") && !status.contains("class large: no runner")
    });
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(github.deletes().len(), 1, "{}", pool.output());
    assert_eq!(github.state().live_max, 5);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A runner that has a job is never retired, and neither is a class's only runner. While every runner of the class
/// that holds two places works, GitHub is not asked to take any off, though a runner of a third class waits for a
/// job: it is that class's only one. The status says which class waits and why, and the class gets the first place a
/// job frees.
#[test]
fn a_runner_that_has_a_job_is_never_retired_and_the_status_says_which_class_waits() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place(
        &github,
        &[class_of("one", "4GiB", 1), class_of("small", "4GiB", 2)],
        3,
    );
    assert_eq!(live_of(&github, "one"), 1);
    assert_eq!(live_of(&github, "small"), 2);
    // Both runners of the class that holds two places take a job that lasts while the test looks.
    github.queue(&["arca-small"], "first long job", 10.0);
    github.queue(&["arca-small"], "second long job", 10.0);
    wait_for(&pool, "both runners at work", || {
        totals(&pool).contains(" busy=2 idle=1 ")
    });

    pool.memory(64 * GIB, 60 * GIB);
    let waits = "arca-runner-pool: WARNING: class large: no runner, and every place under the cap of 3 is held, and \
                 no class that holds two or more has a runner that can be asked to give its place up. A runner that \
                 has a job, that is starting, or that GitHub gave no id for, is never retired, and one that is \
                 updating itself not before its update is over: the class waits until a job ends or an update is \
                 over\n";
    wait_for(&pool, "the status that says which class waits", || {
        pool.read("logs/status.txt").contains(waits)
    });
    assert!(github.deletes().is_empty(), "{}", pool.output());

    wait_for(&pool, "both jobs done", || pool.jobs().len() == 2);
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    let results: Vec<(String, String)> = pool
        .jobs()
        .iter()
        .map(|job| (job[4].clone(), job[5].clone()))
        .collect();
    assert!(
        results.contains(&("first long job".to_string(), "Succeeded".to_string()))
            && results.contains(&("second long job".to_string(), "Succeeded".to_string())),
        "{results:?}"
    );
    // Nothing was retired at any moment: the places came free when the jobs ended. The third class has the runner
    // it had.
    assert!(github.deletes().is_empty(), "{}", pool.output());
    assert_eq!(
        github
            .registrations()
            .iter()
            .filter(|seen| seen.body.contains("-one-"))
            .count(),
        1
    );
    assert_eq!(live_of(&github, "one"), 1);
    assert!(
        !pool.output().contains("retired and its place"),
        "{}",
        pool.output()
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// That a runner waits for a job is read at one moment and its place is given up at another, and a job can come in
/// between. The pool asks GitHub first, and GitHub does not take off a runner that has a job: the runner is kept, its
/// job runs to its end, and it is not asked again.
#[test]
fn a_runner_that_takes_a_job_as_it_is_asked_to_give_its_place_up_keeps_its_job() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place(&github, &[class_of("small", "4GiB", 2)], 2);
    // GitHub keeps the request to take a runner off, and meanwhile hands both runners a job.
    github.state().hold_deletes = true;
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the request to take a runner off", || {
        github.held() == 1
    });
    github.queue(&["arca-small"], "came in between", 5.0);
    github.queue(&["arca-small"], "came in between too", 5.0);
    wait_for(&pool, "both runners handed a job", || {
        github
            .state()
            .runners
            .iter()
            .filter(|runner| runner.jobs > 0)
            .count()
            == 2
    });
    github.release();

    let kept = "arca-runner-pool: slot 0 (small): its runner is kept: it was asked to give its place to class \
                large, and GitHub says it has a job (GitHub answered 422 (Bad request - Runner ";
    wait_for(&pool, "the line that says the runner is kept", || {
        pool.output().contains(kept)
    });
    wait_for(&pool, "both jobs done", || pool.jobs().len() == 2);
    let mut ran: Vec<(String, String, String)> = pool
        .jobs()
        .iter()
        .map(|job| (job[1].clone(), job[5].clone(), job[6].clone()))
        .collect();
    ran.sort();
    assert_eq!(ran.len(), 2);
    for (index, (slot, result, seconds)) in ran.iter().enumerate() {
        assert_eq!(slot, &index.to_string());
        assert_eq!(result, "Succeeded");
        // The whole job ran: it was not cut short.
        assert!(seconds.parse::<u64>().expect("seconds") >= 4, "{ran:?}");
    }
    // GitHub took no runner off, and the pool retired none.
    assert!(github.state().runners.iter().all(|runner| !runner.deleted));
    assert!(
        !pool.output().contains("retired and its place"),
        "{}",
        pool.output()
    );
    // The runner GitHub kept was asked once. Slot 1's runner may be asked too, when the pool read it as waiting before
    // its job showed (a loaded machine): GitHub keeps it as well, which is the same race, answered the same way.
    assert_eq!(
        pool.output()
            .matches("slot 0 (small): its runner is kept")
            .count(),
        1,
        "{}",
        pool.output()
    );
    // And a kept runner of slot 1 is never asked again either.
    assert!(
        pool.output()
            .matches("slot 1 (small): its runner is kept")
            .count()
            <= 1,
        "{}",
        pool.output()
    );
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// GitHub's yes is not yet a retirement. It answers 204 also for a runner it no longer has, and it removes a
/// just-in-time runner that has ended its one job: a runner that took a job and ended it while it was asked to give
/// its place up gets the same 204 as one that was taken off. The pool reads the runner's own output after the
/// answer: the job is recorded as every job is, and nothing is called a retirement.
#[test]
fn a_runner_that_ended_its_job_while_it_was_asked_has_its_job_recorded_and_is_not_retired() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place(&github, &[class_of("small", "4GiB", 2)], 2);
    // GitHub keeps the request to take a runner off, and meanwhile both runners take a short job and end it.
    github.state().hold_deletes = true;
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the request to take a runner off", || {
        github.held() == 1
    });
    github.queue(&["arca-small"], "ended in between", 0.3);
    github.queue(&["arca-small"], "ended in between too", 0.3);
    wait_for(&pool, "both jobs ended on GitHub", || {
        github.state().finished.len() == 2
    });
    github.release();

    // Both jobs are in the pool's record, the one of the runner that was asked among them.
    wait_for(&pool, "both jobs in the pool's record", || {
        pool.jobs().len() == 2
    });
    let mut ran: Vec<(String, String)> = pool
        .jobs()
        .iter()
        .map(|job| (job[1].clone(), job[5].clone()))
        .collect();
    ran.sort();
    assert_eq!(
        ran,
        [
            ("0".to_string(), "Succeeded".to_string()),
            ("1".to_string(), "Succeeded".to_string())
        ]
    );
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    wait_for(&pool, "both jobs counted", || {
        totals(&pool).contains(" jobs_done=2 ")
    });
    // GitHub was asked, answered yes, and took nothing off; the pool called nothing a retirement or a failure.
    assert!(!github.deletes().is_empty(), "{}", pool.output());
    assert!(github.state().runners.iter().all(|runner| !runner.deleted));
    assert!(
        !pool.output().contains("retired and its place"),
        "{}",
        pool.output()
    );
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// GitHub answers neither yes nor no to taking a runner off: it is not well (500), it does not take the credential
/// (403, 401), or it does not find what the request names (404). A 404 is no "gone": the real service answers 204
/// for a runner that is gone, so a 404 says the request did not reach the runner, and GitHub may still hold it.
/// Nothing is retired: the runner stays registered and may take a job. The pool says so once for each answer, keeps
/// it in the status, and asks again after a pause until GitHub answers.
#[test]
fn an_answer_that_is_neither_yes_nor_no_retires_nothing_is_said_once_and_is_asked_again_after_a_pause()
 {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place(&github, &[class_of("small", "4GiB", 2)], 2);
    // The pause is the pool's longest after a failure, which is one second in these tests.
    let said = |answer: &str| {
        format!(
            "arca-runner-pool: class large: no runner, and every place under the cap of 2 is held. An idle runner \
             was asked to give its place up and is kept, because GitHub did not take it off: GitHub answered \
             {answer}. One is asked again after a pause, of 1 seconds now\n"
        )
    };
    let answers = [
        (500, "500 (Server Error)"),
        (404, "404 (Not Found)"),
        (403, "403 (Resource not accessible by integration)"),
        (401, "401 (Bad credentials)"),
    ];
    for (code, answer) in answers {
        let asked = github.deletes().len();
        github.state().delete_answer = Some(code);
        if code == 500 {
            pool.memory(64 * GIB, 60 * GIB);
        }
        wait_for(&pool, "the line that says the runner is kept", || {
            pool.output().contains(&said(answer))
        });
        // It is asked again, with a pause between: four requests in a row take more than two seconds. Without the
        // pause one went out at every pass, some five a second here.
        wait_for(&pool, "four requests", || {
            github.deletes().len() >= asked + 4
        });
        let times: Vec<Instant> = github.deletes()[asked..asked + 4]
            .iter()
            .map(|seen| seen.at)
            .collect();
        assert!(
            times[3].duration_since(times[0]) > Duration::from_secs(2),
            "four requests within {:?}",
            times[3].duration_since(times[0])
        );
        let last = format!(
            "The last time one was asked, GitHub did not take the runner off: GitHub answered {answer}\n"
        );
        wait_for(&pool, "the answer in a status block", || {
            pool.read("logs/status.txt").contains(&last)
        });
        // The answer is not said again.
        assert_eq!(
            pool.output().matches(&said(answer)).count(),
            1,
            "{}",
            pool.output()
        );
        // Nothing was retired: both runners wait for a job, and GitHub has both.
        assert_eq!(live_of(&github, "small"), 2);
        assert_eq!(live_of(&github, "large"), 0);
        assert!(github.state().runners.iter().all(|runner| !runner.deleted));
        assert!(totals(&pool).contains(" idle=2 "), "{}", totals(&pool));
        assert_eq!(pool.containers().len(), 4, "{:?}", pool.containers());
    }
    // GitHub answers again: the runner is retired and the class has its place.
    github.state().delete_answer = None;
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    assert!(
        pool.output()
            .contains("slot 0 (small): its idle runner is retired"),
        "{}",
        pool.output()
    );
    for (_, answer) in answers {
        assert_eq!(
            pool.output().matches(&said(answer)).count(),
            1,
            "{}",
            pool.output()
        );
    }
    // None of it was a failure of the pool.
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// Nothing is retired while no new runner can be registered: without a credential, during the pause after a failure,
/// and while the runner group is refused. The class would not get the place the runner gave up. The status says so,
/// and GitHub is not asked; when the last of the three is over, the runner is retired.
#[test]
fn no_runner_is_retired_while_no_new_runner_can_be_registered() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place(&github, &[class_of("small", "4GiB", 2)], 2);
    let note = "arca-runner-pool: class large: no runner, and every place under the cap of 2 is held. No idle runner \
                is retired for it while no new runner can be registered (the slots' own lines say why)\n";
    // Two more status blocks with the note, written after `from`: the controller has made its passes meanwhile.
    let two_more_blocks = |pool: &Pool, what: &str| {
        let from = pool.output().matches(note).count();
        wait_for(pool, what, || {
            pool.output().matches(note).count() >= from + 2
        });
    };

    // No credential.
    fs::remove_file(pool.dir.join("secrets/GITHUB_TOKEN")).expect("the secret taken away");
    pool.memory(64 * GIB, 60 * GIB);
    two_more_blocks(&pool, "the status without a credential");
    assert!(github.deletes().is_empty(), "{}", pool.output());

    // The pause after a failure: it is written where a failed slot writes it, an hour long.
    let later = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the time")
        .as_secs()
        + 3600;
    fs::write(pool.dir.join("run/backoff-until"), format!("{later}\n")).expect("the pause");
    pool.secret("GITHUB_TOKEN", PAT);
    wait_for(&pool, "the slot that says it pauses", || {
        pool.read("logs/status.txt")
            .contains("slot 2 large 8192MiB/2cpu queued (pausing ")
    });
    two_more_blocks(&pool, "the status during the pause");
    assert!(github.deletes().is_empty(), "{}", pool.output());

    // The runner group is refused.
    github.state().groups[1].default = true;
    wait_for(&pool, "the group refused", || {
        pool.read("logs/status.txt")
            .contains("REFUSED: runner group 7 \"arca pool\" is the organisation's default group")
    });
    fs::remove_file(pool.dir.join("run/backoff-until")).expect("the pause over");
    wait_for(&pool, "the slot that says it is held", || {
        pool.read("logs/status.txt")
            .contains("slot 2 large 8192MiB/2cpu queued (held: ")
    });
    two_more_blocks(&pool, "the status while the group is refused");
    assert!(github.deletes().is_empty(), "{}", pool.output());
    assert_eq!(live_of(&github, "small"), 2);

    // All three are over: the runner is retired and the class has its place.
    github.state().groups[1].default = false;
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    assert_eq!(github.deletes().len(), 1, "{}", pool.output());
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// GitHub takes the runner off and its answer is lost: the pool hears an error, keeps the runner, and the runner,
/// gone from GitHub, stops. That is not a failure of the pool: nothing is counted, no slot pauses, the runners keep
/// their layered files, and the class gets the place.
#[test]
fn a_runner_that_stops_after_a_lost_answer_is_taken_as_retired_and_is_no_failure() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    // The pause before the next runner is asked is the pool's own five seconds here, not these tests' one: the slot
    // sees its runner stopped long before. (With one second the next request can come first; GitHub then answers
    // yes for the runner it no longer has, and the slot is retired the usual way, which is as good and says another
    // line.)
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[("POOL_BACKOFF_MAX", "300")],
    );
    github.state().delete_acts = true;
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    let taken = "arca-runner-pool: slot 0 (small): its runner stopped (exit 1) before it took a job, after GitHub was \
                 asked to take it off and gave no clear answer. It is taken as retired: its place is free, and it is \
                 not counted as a failure\n";
    assert!(pool.output().contains(taken), "{}", pool.output());
    wait_for(&pool, "a status with both classes served", || {
        let status = pool.read("logs/status.txt");
        status.contains("slot 2 large 8192MiB/2cpu idle ")
            && !status.contains("class large: no runner")
    });
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    let output = pool.output();
    assert!(
        !output.contains("Slots start again") && !output.contains("image's own files"),
        "{output}"
    );
    // The one runner GitHub took off is the only one that went: no second runner was asked for the class.
    assert_eq!(
        github
            .state()
            .runners
            .iter()
            .filter(|runner| runner.deleted)
            .count(),
        1,
        "{output}"
    );
    assert_eq!(live_of(&github, "small"), 1);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A request to take a runner off names the runner by its id. A runner GitHub gave no id for is never asked: a
/// request without an id names no runner, and nobody knows what it would do.
#[test]
fn a_runner_without_an_id_is_never_asked_of_github() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    github.state().register_without_id = true;
    let mut pool = pool_whose_large_class_has_no_place(&github, &[class_of("small", "4GiB", 2)], 2);
    pool.memory(64 * GIB, 60 * GIB);
    // Both runners are kept, so the class waits.
    let waits = "arca-runner-pool: WARNING: class large: no runner, and every place under the cap of 2 is held, and \
                 no class that holds two or more has a runner that can be asked to give its place up.";
    wait_for(&pool, "the status that says the class waits", || {
        pool.read("logs/status.txt").contains(waits)
    });
    assert!(github.deletes().is_empty(), "{:?}", github.deletes());
    assert_eq!(live_of(&github, "small"), 2);
    // Read before the stop, which finds no id either and asks nothing.
    assert_eq!(pool.stop(), Some(0));
    assert!(github.deletes().is_empty(), "{:?}", github.deletes());
    let _ = fs::remove_dir_all(scratch);
}

/// A runner that is replacing its own files is not asked of GitHub: GitHub tells a runner to update itself before it
/// takes a job. The controller asks only slots it reads as idle, but a slot can find the request and the update in
/// the same look; this test writes the request as the controller would, while the runner updates.
#[test]
fn a_runner_that_is_updating_itself_is_kept_and_github_is_not_asked() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().update_required = true;
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("FAKE_UPDATE_SECONDS", "5".to_string()));
    pool.start(&github);
    wait_for(&pool, "the runner updating itself", || {
        pool.read("logs/status.txt")
            .contains("slot 0 small 4096MiB/2cpu updating ")
    });
    fs::write(pool.dir.join("run/retire/0"), "large\n").expect("the request");
    wait_for(&pool, "the slot's answer", || {
        !pool.read("run/retire/0.answer").is_empty()
    });
    assert_eq!(pool.read("run/retire/0.answer"), "updating\n");
    assert!(github.deletes().is_empty(), "{:?}", github.deletes());
    assert_eq!(github.live().len(), 1);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// The names of the pool's runners of `slot`, as GitHub has them.
fn runners_of_slot(github: &Github, slot: u64) -> Vec<Runner> {
    github
        .state()
        .runners
        .iter()
        .filter(|runner| runner.name.contains(&format!("-small-{slot}-")))
        .cloned()
        .collect()
}

/// A runner that is updating itself when it is asked to give its place up is asked again once its update is over.
/// The controller asks only slots it reads as idle, and a slot can find the request and the update in one look:
/// here the slots look every five seconds, and right after a look GitHub tells the runner to update and the
/// controller asks while its state still reads idle. At its next look it answers that it is updating, says so, and
/// GitHub is not asked; when the update is over it is asked again and retired. The class's other runner has a job all along, so this runner is the only one
/// that can be asked: were it marked "not asked again", the class would have no place until that job ended.
#[test]
fn a_runner_asked_during_its_update_is_asked_again_when_the_update_is_over() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[("POOL_POLL", "5"), ("FAKE_UPDATE_SECONDS", "10")],
    );
    // Longer than the update and the requests below take: were the class to get its place only when this job ends,
    // no runner would have been taken off, and the count of requests below says so.
    github.queue(&["arca-small"], "long job", 60.0);
    wait_for(&pool, "one runner at work", || {
        totals(&pool).contains(" busy=1 idle=1 ")
    });
    let status = pool.read("logs/status.txt");
    let (idle, busy) = if status.contains("slot 0 small 4096MiB/2cpu idle ") {
        (0, 1)
    } else {
        (1, 0)
    };
    assert!(
        status.contains(&format!("slot {busy} small 4096MiB/2cpu busy ")),
        "{status}"
    );
    // Right after a look of the idle slot, so the update and the request both come before its next one.
    let looks = |pool: &Pool| {
        pool.read(&format!("docker/containers/pool1-s{idle}-run/looks"))
            .len()
    };
    let before = looks(&pool);
    wait_for(&pool, "a look of the idle slot", || looks(&pool) > before);
    let look = looks(&pool);
    github.state().update_required = true;
    wait_for(
        &pool,
        "the idle runner updating itself, unseen by its slot",
        || {
            pool.read(&format!("docker/containers/pool1-s{idle}-run/log"))
                .contains("Runner update in progress")
        },
    );
    assert!(totals(&pool).contains(" idle=1 "), "{}", totals(&pool));
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the request, or a look of the slot", || {
        pool.dir.join(format!("run/retire/{idle}")).exists() || looks(&pool) != look
    });
    // What the test is about holds only if the slot did not look in between: say so if the machine was too slow.
    assert_eq!(looks(&pool), look, "the slot looked before it was asked");
    // It was asked while it updated, says so, and cannot be asked now.
    let answered = format!(
        "arca-runner-pool: slot {idle} (small): its runner is updating itself, so GitHub is not asked to take it off \
         now: it can be asked to give its place to class large once its update is over\n"
    );
    wait_for(&pool, "the slot's answer that it is updating", || {
        pool.output().contains(&answered)
    });
    let waits = "arca-runner-pool: WARNING: class large: no runner, and every place under the cap of 2 is held, and \
                 no class that holds two or more has a runner that can be asked to give its place up.";
    wait_for(&pool, "the status that says no runner can be asked", || {
        let status = pool.read("logs/status.txt");
        status.contains(waits)
            && status.contains(&format!("slot {idle} small 4096MiB/2cpu updating "))
    });
    assert!(github.deletes().is_empty(), "{}", pool.output());
    // The update ends: the runner is asked again, GitHub takes it off, and the class has its place.
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    assert!(
        pool.output()
            .contains("(small): its idle runner is retired and its place goes to class large"),
        "{}",
        pool.output()
    );
    assert_eq!(github.deletes().len(), 1, "{}", pool.output());
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// The memory of an unclear answer does not excuse a stop that GitHub's own word contradicts. GitHub answered the
/// request with an error, and then told that runner to update itself: it still had the runner. The update fails and
/// the runner stops before a job. That is the pool's failure, counted and said as for any runner, and the runners
/// start with their image's own files from then on.
#[test]
fn a_runner_that_fails_its_update_after_an_unclear_answer_is_a_failure_all_the_same() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[
            ("POOL_BACKOFF_MAX", "300"),
            ("FAKE_UPDATE_FAILS", "1"),
            ("FAKE_UPDATE_SECONDS", "2"),
        ],
    );
    github.state().delete_answer = Some(500);
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the line that says the runner is kept", || {
        pool.output().contains(
            "is kept, because GitHub did not take it off: GitHub answered 500 (Server Error)",
        )
    });
    github.state().update_required = true;
    let failed = "arca-runner-pool: slot 0 (small) failed: its runner stopped (exit 1) while it was updating itself, \
                  before it took a job.";
    wait_for(&pool, "the failure of the slot that was asked", || {
        pool.output().contains(failed)
    });
    let output = pool.output();
    assert!(!output.contains("It is taken as retired"), "{output}");
    assert!(output.contains("image's own files from now on"), "{output}");
    wait_for(&pool, "the failure in the totals", || {
        totals(&pool).contains(" failures=") && !totals(&pool).contains(" failures=0 ")
    });
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// Marks the runner of slot 0 as GitHub having taken it off: it stops.
fn take_off_the_runner_of_slot_0(github: &Github) {
    let asked = runners_of_slot(github, 0);
    assert_eq!(asked.len(), 1, "{asked:?}");
    let id = asked[0].id;
    github
        .state()
        .runners
        .iter_mut()
        .filter(|runner| runner.id == id)
        .for_each(|runner| runner.deleted = true);
}

/// A request whose answer was lost is one GitHub can have carried out: the fake reads the whole request and closes
/// the connection without a word (curl's exit 52: no status, the request sent; a time that runs out is the same).
/// GitHub then takes the runner off and it stops before a job: that is taken as retired and is no failure.
#[test]
fn a_runner_that_stops_after_a_request_whose_answer_was_lost_is_taken_as_retired() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[("POOL_BACKOFF_MAX", "300")],
    );
    github.state().delete_answer = Some(0);
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the line that says the runner is kept", || {
        pool.output().contains(
            "is kept, because GitHub did not take it off: GitHub could not be reached at http://127.0.0.1:",
        )
    });
    take_off_the_runner_of_slot_0(&github);
    let taken = "arca-runner-pool: slot 0 (small): its runner stopped (exit 1) before it took a job, after GitHub was \
                 asked to take it off and gave no clear answer. It is taken as retired";
    wait_for(&pool, "the stop taken as retired", || {
        pool.output().contains(taken)
    });
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    let output = pool.output();
    assert!(!output.contains("failed: its runner stopped"), "{output}");
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A request that never went out is one GitHub never had. A refused connection is that case: curl says no status
/// (000) and nothing sent, as it was seen to on a closed port. The pool's own refusal of a credential with a
/// character no token has gives the same two, and it is how this test makes it. The runner that was asked then stops
/// before a job, and that is counted and said as for any runner.
#[test]
fn a_runner_that_stops_after_a_request_that_never_went_out_is_a_failure_all_the_same() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[("POOL_BACKOFF_MAX", "300")],
    );
    pool.secret("GITHUB_TOKEN", "not!a-token");
    pool.memory(64 * GIB, 60 * GIB);
    wait_for(&pool, "the line that says the runner is kept", || {
        pool.output().contains(
            "is kept, because GitHub did not take it off: the credential has a character no GitHub token has",
        )
    });
    assert!(github.deletes().is_empty(), "{:?}", github.deletes());
    // GitHub removes that runner for a reason of its own, and it stops.
    take_off_the_runner_of_slot_0(&github);
    let failed = "arca-runner-pool: slot 0 (small) failed: its runner stopped (exit 1) before it took a job.";
    wait_for(&pool, "the failure of the slot that was asked", || {
        pool.output().contains(failed)
    });
    let output = pool.output();
    assert!(!output.contains("It is taken as retired"), "{output}");
    wait_for(&pool, "the failure in the totals", || {
        totals(&pool).contains(" failures=") && !totals(&pool).contains(" failures=0 ")
    });
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// An answer that says GitHub did not act (401, 403, 404) is no lost answer, nor is one whose body was cut off: its
/// status is GitHub's word. The runner that was asked then stops before a job, and that is counted and said as for
/// any runner.
#[test]
fn a_runner_that_stops_after_github_said_it_did_not_act_is_a_failure_all_the_same() {
    for (code, cut) in [(401, false), (403, false), (404, false), (401, true)] {
        let scratch = scratch_dir();
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        github.state().tokens.push(PAT.to_string());
        let mut pool = pool_whose_large_class_has_no_place_with(
            &github,
            &[class_of("small", "4GiB", 2)],
            2,
            &[("POOL_BACKOFF_MAX", "300")],
        );
        github.state().delete_answer = Some(code);
        github.state().cut_delete_answers = cut;
        pool.memory(64 * GIB, 60 * GIB);
        let kept = format!("is kept, because GitHub did not take it off: GitHub answered {code}");
        wait_for(&pool, "the line that says the runner is kept", || {
            pool.output().contains(&kept)
        });
        // GitHub removes that runner for a reason of its own, and it stops.
        take_off_the_runner_of_slot_0(&github);
        let failed = "arca-runner-pool: slot 0 (small) failed: its runner stopped (exit 1) before it took a job.";
        wait_for(&pool, "the failure of the slot that was asked", || {
            pool.output().contains(failed)
        });
        let output = pool.output();
        assert!(
            !output.contains("It is taken as retired"),
            "{code} cut={cut}: {output}"
        );
        wait_for(&pool, "the failure in the totals", || {
            totals(&pool).contains(" failures=") && !totals(&pool).contains(" failures=0 ")
        });
        assert_eq!(pool.stop(), Some(0));
        let _ = fs::remove_dir_all(scratch);
    }
}

/// A runner that updated itself before it was asked is read like any other. It is asked, GitHub takes it off and
/// answers with an error, and the runner stops: taken as retired, no failure. Only an update told after the request
/// is proof that GitHub still had the runner.
#[test]
fn a_runner_that_updated_before_it_was_asked_and_stops_after_an_unclear_answer_is_taken_as_retired()
{
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().tokens.push(PAT.to_string());
    let mut pool = pool_whose_large_class_has_no_place_with(
        &github,
        &[class_of("small", "4GiB", 2)],
        2,
        &[("POOL_BACKOFF_MAX", "300"), ("FAKE_UPDATE_SECONDS", "1")],
    );
    github.state().update_required = true;
    wait_for(&pool, "both runners updated and waiting", || {
        let totals = totals(&pool);
        totals.contains(" idle=2 ") && totals.contains(" runner_updates=2 ")
    });
    github.state().delete_acts = true;
    pool.memory(64 * GIB, 60 * GIB);
    let taken = "its runner stopped (exit 1) before it took a job, after GitHub was asked to take it off and gave no \
                 clear answer. It is taken as retired";
    wait_for(&pool, "the stop taken as retired", || {
        pool.output().contains(taken)
    });
    wait_for(&pool, "a runner of the large class", || {
        live_of(&github, "large") == 1
    });
    let output = pool.output();
    assert!(!output.contains("after it had updated itself"), "{output}");
    assert!(totals(&pool).contains(" failures=0 "), "{}", totals(&pool));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

// ---------------------------------------------------------------------------------------------------------------------
// The runner image with its packages
// ---------------------------------------------------------------------------------------------------------------------

/// The packages a pool adds to the runner image when its settings name none, in the template and in the script alike:
/// what GitHub's ubuntu-latest has and the pinned runner image (Ubuntu 24.04) lacks. libatomic1 is what pnpm loads;
/// build-essential is make, gcc and g++; zstd is what actions/cache compresses with (without it the cache falls back
/// to gzip, another cache version, and no cache saved with zstd restores); wget, skopeo, xz-utils, zip, rsync and gh
/// are plain Ubuntu packages that jobs expect.
const DEFAULT_PACKAGES: &str = "libatomic1 build-essential zstd wget skopeo xz-utils zip rsync gh";

/// A person using the pool found that no actions/cache restored (zstd missing) and that pnpm could not start
/// (libatomic1 missing): both are in the template's default list, which a create without aptPackages keeps.
#[test]
fn the_default_packages_carry_zstd_for_the_actions_cache_and_libatomic1_for_pnpm() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates");
    let template =
        arca::service::load_template(&dir, "github-runner-pool").expect("the template loads");
    let settings = template.settings.as_ref().expect("settings");
    let packages: Vec<&str> = settings["aptPackages"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|package| package.as_str().expect("a name"))
        .collect();
    for needed in [
        "zstd",
        "libatomic1",
        "build-essential",
        "wget",
        "skopeo",
        "xz-utils",
        "zip",
        "rsync",
        "gh",
    ] {
        assert!(packages.contains(&needed), "{needed} not in {packages:?}");
    }
}

/// The recipe the controller builds the runner image from, for these packages.
fn recipe(packages: &str) -> String {
    format!(
        "FROM {RUNNER_IMAGE}\nUSER root\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends {packages} && rm -rf /var/lib/apt/lists/*\nUSER runner\n"
    )
}

/// The `docker build` calls the controller made.
fn builds(pool: &Pool) -> Vec<String> {
    pool.read("docker/calls.log")
        .lines()
        .filter(|line| line.starts_with("build "))
        .map(str::to_string)
        .collect()
}

/// The `docker run` calls that started a runner, as opposed to a slot's Docker daemon.
fn runner_runs(pool: &Pool) -> Vec<String> {
    pool.read("docker/calls.log")
        .lines()
        .filter(|line| line.starts_with("run ") && line.contains("--name pool1-s0-run "))
        .map(str::to_string)
        .collect()
}

/// The controller builds one image from the pinned runner image with the default packages before it begins any slot,
/// every runner starts from that image, and a controller that starts again on the same machine builds nothing.
#[test]
fn the_runner_image_is_built_once_from_the_pinned_image_with_the_default_packages_and_every_runner_starts_from_it()
 {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    // The settings say nothing of packages, as those of a pool created before the setting existed: the default holds.
    let mut pool = one_slot_pool(&github, |settings| {
        assert!(settings.get("aptPackages").is_none());
    });
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    github.queue(&["arca"], "needs a compiler", 0.2);
    wait_for(&pool, "the job", || pool.jobs().len() == 1);
    wait_for(&pool, "a second runner", || {
        github.registrations().len() >= 2 && github.live().len() == 1
    });
    // One build, from the pinned runner image, with the default packages, under the pool's own name.
    let built = builds(&pool);
    assert_eq!(built.len(), 1, "{built:?}");
    let tag = built[0]
        .strip_prefix("build --force-rm -t ")
        .and_then(|rest| rest.strip_suffix(" -"))
        .expect("a build of one name, its recipe on the standard input")
        .to_string();
    let digest = tag.strip_prefix(RUNNER_TAG).expect("the pool's own name");
    assert!(
        digest.len() == 16 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "{tag}"
    );
    assert_eq!(
        pool.read("docker/dockerfiles.log"),
        recipe(DEFAULT_PACKAGES)
    );
    // It was built before any slot was begun, and both runners started from it.
    let calls = pool.read("docker/calls.log");
    let lines: Vec<&str> = calls.lines().collect();
    let build_at = lines
        .iter()
        .position(|line| line.starts_with("build "))
        .expect("the build");
    let first_run = lines
        .iter()
        .position(|line| line.starts_with("run "))
        .expect("a run");
    assert!(build_at < first_run, "{calls}");
    let runs = runner_runs(&pool);
    assert!(runs.len() >= 2, "{runs:?}");
    for run in &runs {
        assert!(run.contains(&format!(" {tag} /bin/bash -c ")), "{run}");
        assert!(!run.contains(RUNNER_IMAGE), "{run}");
    }
    assert!(pool.output().contains(&format!(
        "the runner image {tag} is built: every new runner starts from it"
    )));
    assert_eq!(pool.jobs()[0][5], "Succeeded");
    assert_eq!(pool.stop(), Some(0));

    // A controller that starts again finds the image and builds nothing; its runners start from the same image.
    pool.start(&github);
    wait_for(&pool, "a runner after the restart", || {
        runner_runs(&pool).len() > runs.len() && github.live().len() == 1
    });
    assert_eq!(builds(&pool).len(), 1);
    assert!(!pool.output().contains("building the runner image"));
    assert!(
        runner_runs(&pool)
            .last()
            .is_some_and(|run| run.contains(&format!(" {tag} /bin/bash -c ")))
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// aptPackages given at create replaces the default; an empty list runs the pinned image as it is; a list that names
/// no package is said in words and nothing is registered.
#[test]
fn the_packages_an_operator_names_are_the_ones_installed_and_an_empty_list_adds_none() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |settings| {
        settings["aptPackages"] = json!([
            "libatomic1",
            "build-essential",
            "zstd",
            "libssl-dev=3.0.13-0ubuntu3"
        ]);
    });
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    assert_eq!(builds(&pool).len(), 1);
    assert_eq!(
        pool.read("docker/dockerfiles.log"),
        recipe("libatomic1 build-essential zstd libssl-dev=3.0.13-0ubuntu3")
    );
    let run = runner_runs(&pool).pop().expect("a runner");
    assert!(run.contains(&format!(" {RUNNER_TAG}")), "{run}");
    assert!(!run.contains(RUNNER_IMAGE), "{run}");
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    // Another list is another image: the name follows what it is built from.
    let mut other = one_slot_pool(&github, |settings| {
        settings["aptPackages"] = json!(["libatomic1"]);
    });
    other.start(&github);
    wait_for(&other, "an idle runner", || github.live().len() == 1);
    assert_eq!(other.read("docker/dockerfiles.log"), recipe("libatomic1"));
    assert_eq!(other.stop(), Some(0));
    drop(other);

    let mut plain = one_slot_pool(&github, |settings| {
        settings["aptPackages"] = json!([]);
    });
    plain.start(&github);
    wait_for(&plain, "an idle runner", || github.live().len() == 1);
    assert!(builds(&plain).is_empty());
    let run = runner_runs(&plain).pop().expect("a runner");
    assert!(
        run.contains(&format!(" {RUNNER_IMAGE} /bin/bash -c ")),
        "{run}"
    );
    assert_eq!(plain.stop(), Some(0));
    drop(plain);

    let registered = github.registrations().len();
    for wrong in [
        json!(["Build-Essential"]),
        json!(["make; reboot"]),
        json!(["make\nRUN reboot"]),
        json!(["*"]),
        json!([""]),
        json!(["-o"]),
        json!("build-essential"),
        json!([7]),
    ] {
        let mut pool = one_slot_pool(&github, |settings| {
            settings["aptPackages"] = wrong.clone();
        });
        pool.start(&github);
        wait_for(&pool, "the words for the setting", || {
            pool.output()
                .contains("settings: aptPackages is a list of at most 64 Ubuntu package names")
        });
        // A pool whose settings cannot be used ends with 1 at its stop, as for every other setting.
        assert_eq!(pool.stop(), Some(1), "{wrong}");
        assert!(builds(&pool).is_empty(), "{wrong}");
    }
    assert_eq!(github.registrations().len(), registered);
    let _ = fs::remove_dir_all(scratch);
}

/// A build that fails is said, with the image, the step and the package manager's own words, and no runner is
/// registered or started while there is no image. Its stopped container is not left behind, and each further failure
/// waits twice as long, up to the cap. It is tried again, and the pool starts once a build succeeds.
#[test]
fn a_runner_image_that_cannot_be_built_is_said_and_no_runner_starts_on_it() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("POOL_BUILD_RETRY", "1".to_string()));
    pool.env.push(("POOL_BACKOFF_MAX", "4".to_string()));
    fs::write(
        pool.dir.join("docker/fail-build"),
        "E: Unable to locate package libatomic1\n",
    )
    .expect("a build that fails");
    pool.start(&github);
    // Four failures: the retries after them wait 1, 2, 4 and then 4 seconds, the cap.
    wait_for(&pool, "four failed builds said", || {
        pool.output().matches("could not be built").count() >= 4
    });
    let built = builds(&pool);
    assert!(built.len() >= 4, "{built:?}");
    for call in &built {
        assert!(call.starts_with("build --force-rm -t "), "{call}");
    }
    // A failed step's container is removed by the build itself: no container of the failed build is left.
    assert_eq!(pool.containers(), Vec::<String>::new());
    let pauses: Vec<u64> = pool
        .output()
        .lines()
        .filter_map(|line| line.split("it is tried again in ").nth(1))
        .filter_map(|rest| rest.split(' ').next())
        .filter_map(|seconds| seconds.parse().ok())
        .collect();
    assert!(pauses.len() >= 4, "{pauses:?}");
    assert_eq!(&pauses[..4], &[1, 2, 4, 4], "{pauses:?}");
    let output = pool.output();
    assert!(
        output.contains(&format!(
            "could not be built (docker build FROM {RUNNER_IMAGE}, step apt-get install {DEFAULT_PACKAGES}): "
        )),
        "{output}"
    );
    assert!(
        output.contains("E: Unable to locate package libatomic1"),
        "{output}"
    );
    assert!(output.contains("returned a non-zero code: 100"), "{output}");
    assert!(
        output.contains("No runner starts without it; it is tried again in 1 seconds"),
        "{output}"
    );
    assert!(output.contains(&format!(
        "{}/runner-image-build.log",
        pool.dir.join("logs").display()
    )));
    // Nothing was begun: no runner on GitHub, no container, no slot.
    assert!(github.registrations().is_empty());
    assert!(runner_runs(&pool).is_empty());
    assert!(
        !pool
            .read("docker/calls.log")
            .lines()
            .any(|line| line.starts_with("run ")),
        "{}",
        pool.read("docker/calls.log")
    );
    assert_eq!(pool.containers(), Vec::<String>::new());

    // The mirror answers again: the next try builds it, and the runners start from it.
    fs::remove_file(pool.dir.join("docker/fail-build")).expect("the build may succeed");
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    let run = runner_runs(&pool).pop().expect("a runner");
    assert!(run.contains(&format!(" {RUNNER_TAG}")), "{run}");
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A runner at its job when the controller stops is left to finish it: its containers are not removed and GitHub is
/// not asked to take it off. The controller that starts next watches it to its end, records its job, and only then
/// gives the slot a fresh runner, from its own runner image. The fake runner lives in a session of its own here, as a
/// container outlives the controller that started it.
#[test]
fn a_job_that_runs_when_the_controller_restarts_runs_to_its_end_and_is_recorded() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("FAKE_DETACH", "1".to_string()));
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    let runner = github.live()[0].clone();
    github.queue(&["arca"], "a long job", 10.0);
    wait_for(&pool, "the slot shown as busy", || {
        pool.read("run/slots/0").starts_with("busy\t")
    });
    assert_eq!(pool.stop(), Some(0));
    let first = pool.output();
    assert!(
        first.contains(
            "slot 0 (small): its runner is at its job \"a long job\" and is left to finish it"
        ),
        "{first}"
    );
    // The job's containers are there, its note is on the slot's disk, and GitHub still has its runner.
    assert_eq!(pool.containers(), ["pool1-s0-dind", "pool1-s0-run"]);
    assert!(pool.dir.join("state/slots/0/kept").is_file());
    assert!(github.deletes().is_empty());
    let before = pool.read("docker/calls.log").lines().count();

    pool.start(&github);
    wait_for(&pool, "the job recorded by the next controller", || {
        pool.jobs().len() == 1
    });
    let job = &pool.jobs()[0];
    assert_eq!(
        (job[4].as_str(), job[5].as_str()),
        ("a long job", "Succeeded")
    );
    let seconds: u64 = job[6].parse().expect("seconds");
    assert!(seconds >= 9, "timed from when it began: {seconds}");
    assert!(pool.output().contains(&format!(
        "slot 0 (small): the runner {} was left at its job \"a long job\" when the controller before this one stopped",
        runner.name
    )));
    // The runner ended its job by itself and told GitHub so: its container was never removed under it.
    {
        let state = github.state();
        let ran = state
            .runners
            .iter()
            .find(|r| r.id == runner.id)
            .expect("the runner");
        assert!(ran.done && !ran.deleted, "{ran:?}");
        assert!(state.finished.contains(&runner.name));
    }
    let after: Vec<String> = pool
        .read("docker/calls.log")
        .lines()
        .skip(before)
        .map(str::to_string)
        .collect();
    assert!(
        !after
            .iter()
            .any(|call| call.starts_with("rm ") && call.contains("id-pool1-s0-")),
        "the next controller did not clear the job's containers away: {after:?}"
    );
    // Then the slot has a fresh runner, from the runner image with its packages.
    wait_for(&pool, "a fresh runner", || {
        github.live().iter().any(|live| live.id != runner.id)
    });
    assert!(!pool.dir.join("state/slots/0/kept").exists());
    let run = runner_runs(&pool).pop().expect("a runner");
    assert!(run.contains(&format!(" {RUNNER_TAG}")), "{run}");
    // An idle runner is still taken off GitHub at a stop, and nothing is left.
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(pool.containers(), Vec::<String>::new());
    assert!(!pool.dir.join("state/slots/0/kept").exists());
    let _ = fs::remove_dir_all(scratch);
}

/// A runner left at its job is adopted when the next controller starts, and its job is timed to when the runner's
/// own container ended, not to when that controller next looked: the gap in which nothing watched it is no part of
/// the job.
#[test]
fn an_adopted_job_is_timed_to_its_runners_end_and_not_the_unwatched_gap() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    let mut pool = one_slot_pool(&github, |_| {});
    pool.env.push(("FAKE_DETACH", "1".to_string()));
    pool.start(&github);
    wait_for(&pool, "an idle runner", || github.live().len() == 1);
    let kept = github.live()[0].clone();
    github.queue(&["arca"], "a job nobody watches", 6.0);
    wait_for(&pool, "the slot shown as busy", || {
        pool.read("run/slots/0").starts_with("busy\t")
    });
    assert_eq!(pool.stop(), Some(0));
    assert!(pool.dir.join("state/slots/0/kept").is_file());
    // The runner ends its job while no controller is there, and the ended container stays for a while before the
    // next controller starts. Those seconds are the gap the job's time must not include.
    let ended = pool.dir.join("docker/containers/pool1-s0-run/exit");
    wait_for(&pool, "the runner to end its job by itself", || {
        ended.is_file()
    });
    std::thread::sleep(Duration::from_secs(5));

    pool.start(&github);
    wait_for(&pool, "the job recorded by the next controller", || {
        pool.jobs().len() == 1
    });
    let job = &pool.jobs()[0];
    assert_eq!(
        (job[4].as_str(), job[5].as_str()),
        ("a job nobody watches", "Succeeded")
    );
    // About the six seconds the job took. A time taken when the next controller looked would be eleven or more.
    let seconds: u64 = job[6].parse().expect("seconds");
    assert!(
        (5..=8).contains(&seconds),
        "the unwatched gap is no part of the job: {seconds}"
    );
    wait_for(&pool, "a fresh runner", || {
        github.live().iter().any(|live| live.id != kept.id)
    });
    assert_eq!(pool.stop(), Some(0));
    assert_eq!(pool.containers(), Vec::<String>::new());
    let _ = fs::remove_dir_all(scratch);
}

// ---------------------------------------------------------------------------------------------------------------------
// Registration-token mode
// ---------------------------------------------------------------------------------------------------------------------

/// A registration token as an organisation owner gets one from GitHub, made for these tests.
const REGISTRATION_TOKEN: &str = "AABBREGISTRATIONSYNTHETIC0123456789XYZ";

/// A pool of `slots` small slots for the organisation in registration-token mode, with no credential.
fn registration_pool(slots: u64, change: impl FnOnce(&mut Value)) -> Pool {
    let mut settings = settings(
        json!([small(slots)]),
        slots,
        &format!("https://github.com/{ORG}"),
    );
    settings["registration"] = json!("registration-token");
    settings["runnerGroup"] = json!("arca-pool");
    change(&mut settings);
    Pool::new(&settings, 64 * GIB, 60 * GIB)
}

fn mode(pool: &Pool, path: &str) -> u32 {
    fs::metadata(pool.dir.join(path))
        .expect(path)
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn a_persistent_runner_clears_job_cache_residue_unless_keeping_is_enabled() {
    for keep in [false, true] {
        let scratch = scratch_dir();
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
        let mut pool = registration_pool(1, |settings| {
            if keep {
                settings["keepBetweenJobs"] = json!(true);
            }
        });
        pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
        pool.start(&github);
        github.queue(&["arca"], "write daemon residue", 0.1);
        wait_for(&pool, "the first job completed its boundary", || {
            pool.jobs().len() == 1
        });
        github.queue(&["arca"], "read daemon residue", 0.1);
        wait_for(&pool, "the same runner checked its caches", || {
            pool.jobs().len() == 2
        });
        let expected = if keep { "9" } else { "0" };
        assert_eq!(pool.read("docker/pool1-s0.residue").trim(), expected);
        let first_daemon = pool.read("docker/pool1-s0.write-daemon");
        let next_daemon = pool.read("docker/pool1-s0.read-daemon");
        assert!(!first_daemon.is_empty() && !next_daemon.is_empty());
        assert_eq!(first_daemon == next_daemon, keep);
        assert!(pool.jobs().iter().all(|job| job[5] == "Succeeded"));
        assert_eq!(github.state().registered.len(), 1);
        let calls = pool.read("docker/calls.log");
        let mut starts = calls
            .lines()
            .filter(|line| line.starts_with("run -d --name pool1-s0-run "));
        let start = starts.next().expect("one persistent runner");
        assert!(starts.next().is_none(), "{calls}");
        assert_eq!(
            start.contains("-e ACTIONS_RUNNER_HOOK_JOB_STARTED=/run/arca/job-started.sh "),
            !keep
        );
        assert_eq!(
            start.contains("/run/job-started.sh:/run/arca/job-started.sh:ro "),
            !keep
        );
        assert_eq!(
            start.contains("-e ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/run/arca/job-completed.sh "),
            !keep
        );
        assert_eq!(
            start.contains("/run/job-started.sh:/run/arca/job-completed.sh:ro "),
            !keep
        );
        if !keep {
            assert_eq!(mode(&pool, "run/job-started.sh"), 0o555);
            let owner = |path| fs::metadata(pool.dir.join(path)).expect(path).uid();
            assert_eq!(owner("run/job-started.sh"), owner("run"));
            assert!(start.contains("/boundary:/run/arca/boundary:ro "));
            assert!(start.contains("/boundary/request:/run/arca/boundary/request:rw "));
            assert!(start.contains("--network container:pool1-s0-net "));
            assert!(!pool.dir.join("state/slots/0/work/.job-marker").exists());
            assert!(
                !pool
                    .dir
                    .join("docker/containers/pool1-s0-run/private-tmp/.job-marker")
                    .exists()
            );
            for daemon in calls
                .lines()
                .filter(|line| line.starts_with("run -d --name pool1-s0-dind "))
            {
                assert!(
                    daemon.contains("--network container:pool1-s0-net "),
                    "{daemon}"
                );
                assert!(daemon.contains("--cpuset-cpus "), "{daemon}");
                assert!(daemon.contains("/proc/meminfo,readonly"), "{daemon}");
            }
        }
        assert_eq!(pool.stop(), Some(0));
        let _ = fs::remove_dir_all(scratch);
    }
}

#[test]
fn a_fresh_persistent_runner_clears_root_owned_work_and_shared_network_residue() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);

    let mut finished = 0;
    let mut observed = Vec::new();
    for residue in ["root work", "network residue"] {
        for action in ["write", "read"] {
            github.queue(&["arca"], &format!("{action} {residue}"), 0.1);
            finished += 1;
            wait_for(&pool, "the job completed its boundary", || {
                pool.jobs().len() == finished
            });
        }
        observed.push(pool.read("docker/pool1-s0.residue").trim().to_owned());
    }
    assert_eq!(observed, ["0", "0"], "root-owned work and network markers");
    assert!(pool.jobs().iter().all(|job| job[5] == "Succeeded"));
    assert_eq!(github.state().registered.len(), 1);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_failed_daemon_reset_stops_the_persistent_runner_until_it_can_start_clean() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    let removal = pool.dir.join("docker/failed-reset-removal");
    let poll = pool.dir.join("docker/failed-reset-poll");
    run_ok(Command::new("mkfifo").arg(&removal).arg(&poll));
    // Keep the removal FIFO open so the fake runner can notify Docker even before its reader opens it.
    let _removal = fs::File::options()
        .read(true)
        .write(true)
        .open(removal)
        .expect("the runner removal gate");
    let mut poll = fs::File::options()
        .read(true)
        .write(true)
        .open(poll)
        .expect("the runner poll gate");
    pool.start(&github);
    github.queue(&["arca"], "fail daemon reset", 0.1);
    let refused = pool.dir.join("docker/refuse-hook-cleanup");
    wait_for(&pool, "the failed boundary stopped the runner", || {
        pool.output().contains(
            "the job boundary could not verify or reset the slot's Docker daemon and caches",
        ) && !pool.dir.join("docker/containers/pool1-s0-run").exists()
    });
    // The fake Docker removes the directory while the runner still has a poll in flight.
    // Let that process finish before offering the next job, as a real container removal would.
    writeln!(poll, "continue").expect("release the in-flight poll");
    wait_for(&pool, "the removed fake runner to exit", || {
        pool.dir.join("docker/failed-reset-runner-exited").exists()
    });
    github.queue(&["arca"], "read caches", 0.1);
    wait_for(
        &pool,
        "a dirty daemon still blocks the slot on retry",
        || {
            pool.output()
                .matches("the previous runner or Docker daemon could not be removed")
                .count()
                >= 2 // The first refusal is from reaping the failed runner.
        },
    );
    assert_eq!(github.state().queue.len(), 1);
    assert!(!pool.dir.join("docker/pool1-s0.residue").exists());
    assert_eq!(github.state().registered.len(), 1);

    fs::remove_file(refused).expect("allow the controller to clean the slot");
    wait_for(&pool, "the next job started with clean stores", || {
        pool.jobs()
            .iter()
            .any(|job| job[4] == "read caches" && job[5] == "Succeeded")
    });
    assert_eq!(pool.read("docker/pool1-s0.residue").trim(), "0");
    assert_eq!(github.state().registered.len(), 1);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn a_persistent_runner_cannot_reuse_a_generation_when_completion_was_interrupted() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);
    github.queue(&["arca"], "interrupted job", 0.1);
    wait_for(
        &pool,
        "the first job ended without running its completed hook",
        || {
            pool.jobs()
                .iter()
                .any(|job| job[4] == "interrupted job" && job[5] == "Failed")
        },
    );
    assert!(
        pool.read("state/slots/0/boundary/state")
            .starts_with("running ")
    );
    github.queue(&["arca"], "read caches", 0.1);
    wait_for(
        &pool,
        "the started hook rejected reuse and the slot failed",
        || {
            pool.output().contains(
                "the job boundary could not verify or reset the slot's Docker daemon and caches",
            )
        },
    );
    assert!(!pool.dir.join("docker/pool1-s0.residue").exists());
    assert_eq!(github.state().registered.len(), 1);
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

#[test]
fn fresh_slots_check_work_and_layer_removal_again_after_an_interrupted_reset() {
    for (blocked, failure) in [
        (
            "work",
            "the runner work or socket directory could not be removed",
        ),
        (
            "layer",
            "the layered runner home could not be unmounted or removed",
        ),
        (
            "unmount",
            "the layered runner home could not be unmounted or removed",
        ),
        (
            "interrupted",
            "the runner work or socket directory could not be removed",
        ),
    ] {
        let scratch = scratch_dir();
        let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
        let mut pool = one_slot_pool(&github, |_| {});
        let slot = pool.dir.join("state/slots/0");
        for folder in ["work", "sock", "layer/home", "layer/upper", "layer/work"] {
            fs::create_dir_all(slot.join(folder)).expect("a previous job's directory");
            fs::write(slot.join(folder).join(".job-marker"), "residue").expect("a marker");
        }
        executable(
            &pool.dir.join("bin/rm"),
            &format!(
                "#!/bin/sh\nblocked=$(cat \"$FAKE_DOCKER_DIR/refuse-cleanup\" 2>/dev/null)\n\
                 for path do\n\
                 case $blocked:$path in\n\
                  work:*/slots/0/work|layer:*/slots/0/layer) exit 1;;\n\
                  interrupted:*/slots/0/work) '{}' -rf \"$path\"; exit 1;;\n\
                 esac\ndone\nexec '{}' \"$@\"\n",
                which("rm").display(),
                which("rm").display()
            ),
        );
        if blocked == "unmount" {
            executable(
                &pool.dir.join("bin/umount"),
                "#!/bin/sh\n[ ! -e \"$FAKE_DOCKER_DIR/refuse-cleanup\" ]\n",
            );
            executable(
                &pool.dir.join("bin/mountpoint"),
                &format!(
                    "#!/bin/sh\n[ ! -e \"$FAKE_DOCKER_DIR/refuse-cleanup\" ] || exit 0\nexec '{}' \"$@\"\n",
                    which("mountpoint").display()
                ),
            );
        }
        let refused = pool.dir.join("docker/refuse-cleanup");
        fs::write(&refused, blocked).expect("inject a failed or interrupted removal");
        pool.start(&github);
        wait_for(&pool, "the slot reports the cleanup failure", || {
            pool.output().contains(failure)
        });
        assert!(github.registrations().is_empty(), "{blocked}");
        assert!(!pool.containers().contains(&"pool1-s0-run".to_string()));
        assert_eq!(pool.stop(), Some(0));
        if blocked == "interrupted" {
            assert!(!slot.join("work").exists());
            assert!(slot.join("sock/.job-marker").is_file());
        }

        fs::remove_file(refused).expect("allow the reset to finish");
        pool.start(&github);
        wait_for(&pool, "a runner starts after a successful reset", || {
            pool.containers().contains(&"pool1-s0-run".to_string())
        });
        assert_eq!(github.registrations().len(), 1);
        for folder in ["work", "sock", "layer/home", "layer/upper", "layer/work"] {
            assert!(!slot.join(folder).join(".job-marker").exists(), "{folder}");
        }
        assert_eq!(pool.stop(), Some(0));
        let _ = fs::remove_dir_all(scratch);
    }
}

/// The person's policy forbids a key that can register runners anywhere in the organisation. An owner makes one
/// registration token instead; the pool registers each slot once with it, as a persistent runner in the named group
/// with the class's labels, keeps each runner's registration where only root reads it, deletes the token, and asks
/// GitHub's API nothing. The runners take job after job without being registered again, and come back from their
/// registration when the controller starts again.
#[test]
fn a_registration_token_registers_each_slot_once_as_a_persistent_runner_that_takes_job_after_job() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(2, |_| {});
    pool.start(&github);
    // Without a token nothing is registered, and the slots say what they wait for.
    wait_for(&pool, "the slots waiting for a token", || {
        pool.read("logs/status.txt")
            .contains("queued (waiting for a registration token (GITHUB_REGISTRATION_TOKEN))")
    });
    assert!(github.state().registered.is_empty());
    assert!(
        pool.output()
            .contains("slots 0, 1 have no registration yet: they wait for a registration token")
    );
    pool.secret(
        "GITHUB_REGISTRATION_TOKEN",
        &format!("{REGISTRATION_TOKEN}\n"),
    );
    wait_for(&pool, "two persistent runners online", || {
        github
            .live()
            .iter()
            .filter(|runner| runner.status == "online")
            .count()
            == 2
    });
    let registered = github.state().registered.clone();
    let mut names: Vec<&str> = registered
        .iter()
        .map(|request| request["name"].as_str().expect("a name"))
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["pool1-abcd1234-0", "pool1-abcd1234-1"]);
    for request in &registered {
        assert_eq!(request["url"], format!("https://github.com/{ORG}"));
        assert_eq!(request["group"], "arca-pool");
        // GitHub adds self-hosted, linux and x64 itself.
        assert_eq!(request["labels"], "arca");
        assert_eq!(request["ephemeral"], false);
    }
    for runner in github.live() {
        assert_eq!(runner.labels, ["self-hosted", "linux", "x64", "arca"]);
    }
    // Used, and deleted.
    wait_for(&pool, "the token deleted", || {
        !pool.dir.join("secrets/GITHUB_REGISTRATION_TOKEN").exists()
    });
    wait_for(&pool, "the deletion said", || {
        pool.output()
            .contains("the registration token is deleted: every slot has its registration")
    });
    // Each runner's registration, where only root enters.
    assert_eq!(mode(&pool, "state/registered"), 0o700);
    for slot in 0..2 {
        assert_eq!(mode(&pool, &format!("state/registered/{slot}")), 0o700);
        for file in [".runner", ".credentials", ".credentials_rsaparams"] {
            assert_eq!(
                mode(&pool, &format!("state/registered/{slot}/{file}")),
                0o600
            );
        }
    }
    for n in 1..=4 {
        github.queue(
            &["self-hosted", "linux", "x64", "arca"],
            &format!("build #{n}"),
            0.2,
        );
    }
    wait_for(&pool, "four jobs recorded", || pool.jobs().len() == 4);
    for job in pool.jobs() {
        assert_eq!(job[5], "Succeeded", "{job:?}");
        assert!(job[4].starts_with("build #"), "{job:?}");
        assert!(
            job[9] == "pool1-abcd1234-0" || job[9] == "pool1-abcd1234-1",
            "{job:?}"
        );
    }
    // The same two runners did all four: no registration more, and each slot's container started once.
    assert_eq!(github.state().registered.len(), 2);
    assert_eq!(github.live().len(), 2);
    let calls = pool.read("docker/calls.log");
    for slot in 0..2 {
        assert_eq!(
            calls
                .lines()
                .filter(|line| line.starts_with(&format!("run -d --name pool1-s{slot}-run ")))
                .count(),
            1,
            "{calls}"
        );
    }
    // GitHub's API was never asked anything: the pool holds no credential for it.
    assert!(github.state().seen.is_empty());
    let written = pool.everything_written();
    assert!(
        written.contains("config.sh --url https://github.com/example-org --name pool1-abcd1234-0"),
        "the record of docker's arguments is read"
    );
    assert!(
        !written.contains(REGISTRATION_TOKEN),
        "the registration token was written or put on a command line"
    );
    assert_eq!(pool.stop(), Some(0));
    assert!(pool.output().contains(
        "stopping: runners without a job are stopped and keep their registration for the next start"
    ));
    assert_eq!(pool.containers(), Vec::<String>::new());

    // The next controller starts both runners from their registration, with no token.
    pool.start(&github);
    github.queue(
        &["self-hosted", "linux", "x64", "arca"],
        "after the restart",
        0.2,
    );
    wait_for(&pool, "the job after the restart", || {
        pool.jobs().len() == 5
    });
    assert_eq!(github.state().registered.len(), 2);
    assert!(github.state().seen.is_empty());
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// Registration-token mode names its runner group, or its runners would land in the default one. A token GitHub does
/// not take is said with config.sh's own words, registers nothing, never reaches a record, and is deleted once its
/// hour is over.
#[test]
fn a_registration_token_github_refuses_is_said_and_deleted_after_its_hour_and_the_mode_needs_a_group()
 {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |settings| {
        settings
            .as_object_mut()
            .expect("settings")
            .remove("runnerGroup");
    });
    pool.start(&github);
    wait_for(&pool, "the missing group said", || {
        pool.output()
            .contains("settings: registration-token needs runnerGroup, the name of the organisation's runner group for this pool")
    });
    pool.stop();
    drop(pool);

    // The default group is taken, for an organisation that has no other, and said in every status block.
    let mut pool = registration_pool(1, |settings| settings["runnerGroup"] = json!("Default"));
    pool.start(&github);
    let warning = "runner group \"Default\", registration-token mode: one persistent runner per slot, registered once, which keeps its container between jobs, with the Docker daemon and caches reset after each job, WARNING: the default runner group: every repository it admits can send jobs to these persistent runners; a group limited to selected repositories is safer";
    wait_for(&pool, "the default group's warning at the start", || {
        pool.output()
            .contains(&format!("registering runners in {warning}"))
    });
    wait_for(&pool, "the warning in the status", || {
        pool.read("logs/status.txt").contains(warning)
    });
    assert_eq!(pool.stop(), Some(0));
    drop(pool);

    let mut pool = registration_pool(1, |settings| settings["registration"] = json!("ephemeral"));
    pool.start(&github);
    wait_for(&pool, "an unknown mode said", || {
        pool.output()
            .contains("settings: registration is jit (a just-in-time runner per job")
    });
    pool.stop();
    drop(pool);

    let wrong = "AAWRONGREGISTRATIONSYNTHETIC0123456789";
    let mut pool = registration_pool(1, |_| {});
    pool.env.push(("POOL_TOKEN_LIFE", "10".to_string()));
    pool.start(&github);
    // The token's hour runs from when it is put in, so it is put in once the pool waits for one.
    wait_for(&pool, "the slot waiting for a token", || {
        pool.read("logs/status.txt")
            .contains("queued (waiting for a registration token (GITHUB_REGISTRATION_TOKEN))")
    });
    pool.secret("GITHUB_REGISTRATION_TOKEN", wrong);
    wait_for(&pool, "the refusal in config.sh's words", || {
        pool.output().contains("config.sh did not register the runner pool1-abcd1234-0 (exit 1): ")
            && pool
                .output()
                .contains("Http response code: NotFound from ?POST https://api.github.com/actions/runner-registration?")
    });
    // config.sh's whole output is kept as it said it.
    assert!(
        pool.read("logs/register-0.log")
            .contains("Http response code: NotFound from 'POST https://api.github.com/actions/runner-registration'")
    );
    wait_for(&pool, "the old token deleted", || {
        !pool.dir.join("secrets/GITHUB_REGISTRATION_TOKEN").exists()
            && pool
                .output()
                .contains("the registration token is deleted: it is ")
    });
    wait_for(&pool, "the slot waiting for a new one", || {
        pool.read("logs/status.txt")
            .contains("queued (waiting for a registration token (GITHUB_REGISTRATION_TOKEN))")
    });
    assert!(github.live().is_empty());
    assert!(!pool.dir.join("state/registered/0").exists());
    // Arca writes its stored secrets again at every start: the same token written again is as old as it was, and is
    // deleted without being tried.
    let tried = github.state().registered.len();
    let deleted = pool
        .output()
        .matches("the registration token is deleted: it is ")
        .count();
    pool.secret("GITHUB_REGISTRATION_TOKEN", wrong);
    wait_for(&pool, "the old token deleted again", || {
        !pool.dir.join("secrets/GITHUB_REGISTRATION_TOKEN").exists()
            && pool
                .output()
                .matches("the registration token is deleted: it is ")
                .count()
                > deleted
    });
    assert_eq!(github.state().registered.len(), tried);
    assert!(!pool.everything_written().contains(wrong));
    assert!(github.state().seen.is_empty());
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A registration GitHub no longer has (removed on GitHub, offline for more than 14 days, its name taken) is not
/// started again and again: the slot clears it, says why, and registers again with the next token, with no shell in
/// the machine. The pause after the failure is not set back by a runner that never reached GitHub.
#[test]
fn a_registration_github_dropped_is_cleared_and_a_new_token_registers_the_slot_again() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);
    wait_for(&pool, "the runner online", || {
        github.live().iter().any(|runner| runner.status == "online")
    });
    wait_for(&pool, "the token deleted", || {
        !pool.dir.join("secrets/GITHUB_REGISTRATION_TOKEN").exists()
    });
    // An owner removes the runner on GitHub.
    for runner in &mut github.state().runners {
        runner.deleted = true;
    }
    wait_for(&pool, "the dropped registration said", || {
        pool.output()
            .contains("GitHub no longer has the registration of its runner pool1-abcd1234-0")
    });
    wait_for(&pool, "the slot waiting for a new token", || {
        pool.read("logs/status.txt")
            .contains("queued (waiting for a registration token (GITHUB_REGISTRATION_TOKEN))")
    });
    assert!(!pool.dir.join("state/registered/0").exists());
    // One failure, not a runner started again and again.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        pool.output()
            .matches("slot 0 (small) failed: GitHub no longer has the registration")
            .count(),
        1
    );
    assert_eq!(
        pool.read("docker/calls.log")
            .lines()
            .filter(|line| line.starts_with("run -d --name pool1-s0-run "))
            .count(),
        1
    );
    // A new token, put in the Arca way, registers the slot again under its name.
    let fresh = "AANEWREGISTRATIONSYNTHETIC0123456789Q";
    github.state().registration_token = Some(fresh.to_string());
    pool.secret("GITHUB_REGISTRATION_TOKEN", fresh);
    wait_for(&pool, "the runner online again", || {
        github
            .live()
            .iter()
            .any(|runner| runner.status == "online" && runner.name == "pool1-abcd1234-0")
    });
    assert_eq!(github.state().registered.len(), 2);
    assert!(!pool.everything_written().contains(fresh));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// Two pools of one name in one organisation (two nodes, or names alike in their first twenty characters) never take
/// each other's runners: the name carries each pool's own id, so config.sh --replace replaces only its own.
#[test]
fn two_pools_of_one_name_keep_their_own_runners() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut first = registration_pool(1, |_| {});
    first.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    first.start(&github);
    wait_for(&first, "the first pool's runner online", || {
        github
            .live()
            .iter()
            .filter(|runner| runner.status == "online")
            .count()
            == 1
    });
    let mut second = registration_pool(1, |_| {});
    fs::write(second.dir.join("state/pool-id"), "ef567890\n").expect("another id");
    second.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    second.start(&github);
    wait_for(&second, "both runners online", || {
        github
            .live()
            .iter()
            .filter(|runner| runner.status == "online")
            .count()
            == 2
    });
    let mut names: Vec<String> = github
        .live()
        .iter()
        .map(|runner| runner.name.clone())
        .collect();
    names.sort();
    assert_eq!(names, ["pool1-abcd1234-0", "pool1-ef567890-0"]);
    // Neither was replaced, and the first one still takes jobs.
    assert!(github.state().runners.iter().all(|runner| !runner.deleted));
    github.queue(&["self-hosted", "linux", "x64", "arca"], "one", 0.2);
    github.queue(&["self-hosted", "linux", "x64", "arca"], "two", 0.2);
    wait_for(&first, "both jobs", || {
        first.jobs().len() + second.jobs().len() == 2
    });
    assert!(
        !first
            .output()
            .contains("GitHub no longer has the registration")
    );
    assert!(
        !second
            .output()
            .contains("GitHub no longer has the registration")
    );
    assert_eq!(first.stop(), Some(0));
    assert_eq!(second.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A persistent runner that stops before it reaches GitHub is a failure like any other: the pause before the slot
/// starts again grows, and is not set back by the slot's own start, which reaches nothing.
#[test]
fn a_persistent_runner_that_never_reaches_github_backs_off_longer_each_time() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.env.push(("POOL_BACKOFF_MAX", "20".to_string()));
    pool.env.push(("FAKE_PERSISTENT_DIES", "1".to_string()));
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);
    wait_for(&pool, "the second pause, twice the first", || {
        pool.output().contains(
            "its persistent runner pool1-abcd1234-0 stopped (exit 1) before it took a job. Slots start again in 10 seconds",
        )
    });
    assert_eq!(
        pool.output()
            .matches("before it took a job. Slots start again in 5 seconds")
            .count(),
        1
    );
    // Registered once: its registration is kept, as nothing says GitHub dropped it.
    assert_eq!(github.state().registered.len(), 1);
    assert!(pool.dir.join("state/registered/0/.runner").exists());
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A runner GitHub refuses as it makes its session, with runner 2.338.2's "no longer exists on the server. Please
/// reconfigure the runner.", has its registration cleared, as one removed while it listens does: the slot registers
/// again with the token if it is still there, or waits for a new one.
#[test]
fn a_runner_github_does_not_find_at_its_session_has_its_registration_cleared() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.env
        .push(("FAKE_PERSISTENT_NOT_FOUND", "1".to_string()));
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);
    wait_for(&pool, "the dropped registration said", || {
        pool.output()
            .contains("GitHub no longer has the registration of its runner pool1-abcd1234-0")
    });
    // Cleared: either registered again with the token still there, or waiting for a new one with no registration.
    wait_for(&pool, "registered again, or waiting for a token", || {
        (github.state().registered.len() == 2
            && github
                .live()
                .iter()
                .any(|runner| runner.status == "online" && runner.name == "pool1-abcd1234-0"))
            || (pool
                .read("logs/status.txt")
                .contains("queued (waiting for a registration token (GITHUB_REGISTRATION_TOKEN))")
                && !pool.dir.join("state/registered/0").exists())
    });
    assert_eq!(
        pool.output()
            .matches("slot 0 (small) failed: GitHub no longer has the registration")
            .count(),
        1
    );
    assert!(!pool.output().contains("before it took a job"));
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}

/// A job whose name holds the words of a dropped registration does not clear a working one: a persistent runner that
/// stops after that job is started again with its registration.
#[test]
fn a_job_named_like_a_dropped_registration_keeps_the_registration() {
    let scratch = scratch_dir();
    let github = Github::start(&scratch, &format!("/orgs/{ORG}"));
    github.state().registration_token = Some(REGISTRATION_TOKEN.to_string());
    let mut pool = registration_pool(1, |_| {});
    pool.env
        .push(("FAKE_PERSISTENT_STOPS_AFTER_JOB", "1".to_string()));
    pool.secret("GITHUB_REGISTRATION_TOKEN", REGISTRATION_TOKEN);
    pool.start(&github);
    wait_for(&pool, "the runner online", || {
        github.live().iter().any(|runner| runner.status == "online")
    });
    github.queue(
        &["self-hosted", "linux", "x64", "arca"],
        "please re-configure: the registration has been deleted, Not configured",
        0.2,
    );
    wait_for(&pool, "the runner started again after its job", || {
        pool.output().contains(
            "its persistent runner pool1-abcd1234-0 stopped (exit 1) after 1 jobs; it is started again with its registration",
        )
    });
    wait_for(&pool, "a second runner container", || {
        pool.read("docker/calls.log")
            .lines()
            .filter(|line| line.starts_with("run -d --name pool1-s0-run "))
            .count()
            == 2
    });
    assert!(
        !pool
            .output()
            .contains("GitHub no longer has the registration")
    );
    assert!(pool.dir.join("state/registered/0/.runner").exists());
    assert_eq!(github.state().registered.len(), 1);
    let jobs = pool.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(
        jobs[0][4],
        "please re-configure: the registration has been deleted, Not configured"
    );
    assert_eq!(pool.stop(), Some(0));
    let _ = fs::remove_dir_all(scratch);
}
