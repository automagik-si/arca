//! Exercise the opt-in bootstrap with stand-ins for every privileged command.

use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

const INSTALLER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/install.sh");
const VERSION: &str = env!("CARGO_PKG_VERSION");
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Machine {
    path: PathBuf,
    _socket: UnixListener,
}

impl Machine {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "arca-incus-install-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for dir in ["bin", "home", "run", "fake"] {
            fs::create_dir_all(path.join(dir)).unwrap();
        }
        let uid = Command::new("id").arg("-u").output().unwrap();
        assert!(uid.status.success());
        let runtime = path
            .join("run")
            .join(std::str::from_utf8(&uid.stdout).unwrap().trim());
        fs::create_dir(&runtime).unwrap();
        fs::set_permissions(runtime, Permissions::from_mode(0o700)).unwrap();
        fs::write(path.join("fake/networks.csv"), "lo,loopback,NO,,,,0,\n").unwrap();
        File::create(path.join("fake/pools.csv")).unwrap();
        let socket = UnixListener::bind(path.join("incus.sock")).unwrap();
        let machine = Self {
            path,
            _socket: socket,
        };
        for program in
            "env uname id getconf sha256sum mktemp mkdir chmod mv rm cat ls find sleep expr"
                .split_whitespace()
        {
            let found = Command::new("sh")
                .args(["-c", "command -v \"$1\"", "sh", program])
                .output()
                .unwrap();
            assert!(found.status.success());
            let found = std::str::from_utf8(&found.stdout).unwrap().trim();
            std::os::unix::fs::symlink(found, machine.path.join("bin").join(program)).unwrap();
        }

        machine.tool("base-curl", include_str!("../install_script/fake-curl.sh"));
        machine.tool(
            "curl",
            r#"#!/bin/sh
case $* in
    */onboard) exit 0 ;;
esac
exec "$TOOLS/base-curl" "$@"
"#,
        );
        machine.tool(
            "systemctl",
            r#"#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_DIR/systemctl.log"
if [ "$1" = --user ]; then
    [ "${XDG_RUNTIME_DIR-}" = "$ARCA_INSTALL_RUN_ROOT/$(id -u)" ] || exit 1
fi
case "$*" in
    "cat incus.service") exit 1 ;;
    "enable --now incus.socket incus.service") exit 0 ;;
    "--user restart arca.service") : >"$FAKE_DIR/node-running" ;;
    "--user "*) ;;
    *) exit 1 ;;
esac
"#,
        );
        machine.tool(
            "xdg-open",
            r#"#!/bin/sh
echo "$1" >>"$FAKE_DIR/open.log"
exit 1
"#,
        );
        machine.tool(
            "sudo",
            r#"#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_DIR/sudo.log"
unset LC_ALL LANGUAGE
exec "$@"
"#,
        );
        machine.tool("apt-cache", "#!/bin/sh\n[ \"$*\" = 'show incus' ]\n");
        machine.tool(
            "apt-get",
            r#"#!/bin/sh
case "$*" in
    update | "install -y incus") ;;
    *) exit 1 ;;
esac
"#,
        );
        machine.tool(
            "incus",
            r#"#!/bin/sh
case "$*" in
    "admin waitready --timeout=30" | "admin init --minimal") ;;
    "--force-local storage list "*" --columns "* | "--force-local network list "*" --columns "*)
        echo 'Error: unknown flag: --columns' >&2
        exit 1
        ;;
    "--force-local storage list --format csv") cat "$FAKE_DIR/pools.csv" ;;
    "--force-local network list --format csv")
        [ "${LC_ALL-}" = C ] || exit 1
        cat "$FAKE_DIR/networks.csv"
        ;;
    *) exit 1 ;;
esac
"#,
        );
        machine.tool("usermod", "#!/bin/sh\n[ \"$1 $2\" = '-aG incus-admin' ]\n");
        machine.tool(
            "sg",
            r#"#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_DIR/sg.log"
[ "$1 $2" = 'incus-admin -c' ] && [ "$_ARCA_INSTALL_SG_REEXEC" = 1 ] || exit 1
if [ ! -e "$FAKE_DIR/group-will-not-help" ]; then
    chmod 0600 "$INCUS_SOCKET"
fi
exec /bin/sh -c "$3"
"#,
        );
        fs::write(
            machine.path.join("os-release"),
            "ID=ubuntu\nVERSION_CODENAME=noble\n",
        )
        .unwrap();
        machine.release(VERSION);
        machine
    }

    fn tool(&self, name: &str, script: &str) {
        let path = self.path.join("bin").join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    fn release(&self, version: &str) {
        let release = self.path.join("fake/release").join(format!("v{version}"));
        fs::create_dir_all(&release).unwrap();
        let bin = format!("arca-{version}-linux-{}", std::env::consts::ARCH);
        let program = include_str!("../install_script/fake-arca.sh")
            .replace("@VERSION@", version)
            .replace(
                "    door=\n",
                "    door='\"loopback\":{\"addr\":\"127.0.0.1:7471\",\"open\":true},'\n",
            );
        fs::write(release.join(&bin), &program).unwrap();
        let checksum: String = Sha256::digest(program.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        fs::write(release.join("SHA256SUMS"), format!("{checksum}  {bin}\n")).unwrap();
    }

    fn take_away_socket_access(&self) {
        fs::set_permissions(self.path.join("incus.sock"), Permissions::from_mode(0o000)).unwrap();
    }

    fn run(&self, args: &[&str], piped: bool) -> Output {
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("HOME", self.path.join("home"))
            .env("ARCA_INSTALL_RUN_ROOT", self.path.join("run"))
            .env("INCUS_SOCKET", self.path.join("incus.sock"))
            .env("ARCA_INSTALL_OS_RELEASE", self.path.join("os-release"))
            .env("ARCA_INSTALL_TCP_TABLES", self.path.join("no-listeners"))
            .env("ARCA_INSTALL_WAIT", "1")
            .env("TOOLS", self.path.join("bin"))
            .env("PATH", self.path.join("bin"))
            .env("FAKE_DIR", self.path.join("fake"))
            .env("FAKE_PATH", std::env::var_os("PATH").unwrap())
            .env("FAKE_ARCA_SECRET", "scratch-install-token");
        if piped {
            command
                .args(["-s", "--"])
                .stdin(Stdio::from(File::open(INSTALLER).unwrap()));
        } else {
            command.arg(INSTALLER).stdin(Stdio::null());
        }
        command.args(args).output().unwrap()
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.path.join("fake").join(format!("{name}.log"))).unwrap_or_default()
    }

    fn home(&self) -> PathBuf {
        self.path.join("home")
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn assert_success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn assert_refused(machine: &Machine, expected: &str) {
    let output = machine.run(&["--install-incus"], false);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains(expected), "{error}");
    assert!(machine.log("sudo").is_empty());
    assert!(machine.home().read_dir().unwrap().next().is_none());
}

#[test]
fn refuses_an_unsupported_distribution_and_missing_sudo() {
    let machine = Machine::new();
    machine.take_away_socket_access();
    fs::write(machine.path.join("os-release"), "ID=other\n").unwrap();
    assert_refused(&machine, "supported Debian or Ubuntu Linux");
    fs::remove_file(machine.path.join("bin/sudo")).unwrap();
    assert_refused(&machine, "needs sudo");
}

#[test]
fn uses_an_existing_incus_without_elevation_and_prints_the_first_access_url() {
    let machine = Machine::new();
    for args in [&["--install-incus"][..], &["--install-incus", "--open"]] {
        let stdout = assert_success(machine.run(args, false));
        assert!(
            stdout.contains("First-access UI: http://127.0.0.1:7471/onboard"),
            "{stdout}"
        );
        assert!(machine.log("sudo").is_empty());
        assert!(machine.log("sg").is_empty());
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while machine.log("open").is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "browser launcher did not run"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(machine.log("open").trim(), "http://127.0.0.1:7471/onboard");
}

#[test]
fn installs_and_initializes_incus_then_reexecs_the_piped_install_once() {
    let machine = Machine::new();
    machine.take_away_socket_access();
    let version = "0.61.0";
    machine.release(version);
    let stdout =
        assert_success(machine.run(&["--install-incus", "--version", version, "--open"], true));
    assert!(
        stdout.contains("First-access UI: http://127.0.0.1:7471/onboard"),
        "{stdout}"
    );
    let elevate = machine.log("sudo");
    for line in [
        "apt-get update",
        "apt-get install -y incus",
        "systemctl enable --now incus.socket incus.service",
        "incus admin waitready --timeout=30",
        "incus --force-local storage list --format csv",
        "env LC_ALL=C incus --force-local network list --format csv",
        "incus admin init --minimal",
    ] {
        assert!(elevate.lines().any(|command| command == line), "{elevate}");
    }
    assert_eq!(
        elevate
            .lines()
            .filter(|line| line.starts_with("usermod -aG incus-admin "))
            .count(),
        1
    );
    let handoff = machine.log("sg");
    assert_eq!(handoff.lines().count(), 1, "{handoff}");
    assert!(handoff.contains("--version=0.61.0 --open"), "{handoff}");
    let unit = fs::read_to_string(
        machine
            .home()
            .join(Path::new(".config/systemd/user/arca.service")),
    )
    .unwrap();
    let expected = format!(
        "ExecStart={} incus-admin -c \"exec '{}' serve --config '{}'\"",
        machine.path.join("bin/sg").display(),
        machine.home().join(".local/bin/arca").display(),
        machine.home().join(".config/arca/node.json").display(),
    );
    let mut exec_start = unit.lines().filter(|line| line.starts_with("ExecStart="));
    assert_eq!(exec_start.next(), Some(expected.as_str()), "{unit}");
    assert_eq!(exec_start.next(), None, "{unit}");
}

#[test]
fn installs_incus_and_its_client_from_debian_backports_when_needed() {
    let machine = Machine::new();
    machine.take_away_socket_access();
    fs::write(
        machine.path.join("os-release"),
        "ID=debian\nVERSION_CODENAME=bookworm\n",
    )
    .unwrap();
    fs::rename(
        machine.path.join("bin/incus"),
        machine.path.join("fake/incus"),
    )
    .unwrap();
    machine.tool(
        "apt-get",
        r#"#!/bin/sh
printf '%s\n' "$*" >>"$FAKE_DIR/apt-get.log"
case "$*" in
    update | "-s -t bookworm-backports install incus" | "install -y -t bookworm-backports incus") ;;
    "install -y -t bookworm-backports incus-client") mv "$FAKE_DIR/incus" "$TOOLS/incus" ;;
    *) exit 1 ;;
esac
"#,
    );
    assert_success(machine.run(&["--install-incus"], false));
    assert_eq!(
        machine.log("apt-get").lines().collect::<Vec<_>>(),
        [
            "update",
            "-s install incus",
            "-s -t bookworm-backports install incus",
            "install -y -t bookworm-backports incus",
            "install -y -t bookworm-backports incus-client",
        ]
    );
    let elevate = machine.log("sudo");
    assert_eq!(
        elevate
            .lines()
            .filter(|line| line.starts_with("apt-get install "))
            .collect::<Vec<_>>(),
        [
            "apt-get install -y -t bookworm-backports incus",
            "apt-get install -y -t bookworm-backports incus-client",
        ]
    );
    assert!(!elevate.contains("zabbly"), "{elevate}");
}

#[test]
fn only_a_managed_network_or_existing_pool_skips_initialization() {
    let unmanaged = "lo,loopback,NO,\"fixture,YES\",0,\n";
    let multiline = "lo,loopback,NO,,,\"fixture,YES\nlo,loopback,YES\",0,\n";
    for (pools, networks, should_initialize) in [
        ("", "YES\n", true),
        ("", "foo,YES\n", true),
        ("", "incusbr0,bridge,YES,,1,CREATED\n", false),
        ("", unmanaged, true),
        ("", multiline, true),
        ("", "lo,loopback,NO,\"fixture,\"\"YES\"\"\",0,\n", true),
        (
            "",
            concat!(
                "lo,loopback,NO,\"fixture,\"\"YES\"\"\",0,\n",
                "incusbr0,bridge,YES,,1,CREATED\n",
            ),
            false,
        ),
        (
            "",
            concat!(
                "lo,loopback,NO,,,\"fixture,YES\nlo,loopback,YES\",0,\n",
                "incusbr0,bridge,YES,,,,1,CREATED\n",
            ),
            false,
        ),
        ("default,dir,fixture-source,,1,CREATED\n", unmanaged, false),
        ("default,dir,,,,,1,CREATED\n", multiline, false),
        ("default,dir,,1,CREATED\n", unmanaged, false),
    ] {
        let machine = Machine::new();
        machine.take_away_socket_access();
        fs::write(machine.path.join("fake/pools.csv"), pools).unwrap();
        fs::write(machine.path.join("fake/networks.csv"), networks).unwrap();
        assert_success(machine.run(&["--install-incus"], false));
        let elevate = machine.log("sudo");
        assert_eq!(
            elevate
                .lines()
                .filter(|line| *line == "incus admin init --minimal")
                .count(),
            usize::from(should_initialize),
            "pools: {pools:?}, networks: {networks:?}\n{elevate}"
        );
    }
}

#[test]
fn a_group_handoff_that_cannot_reach_incus_stops_without_trying_again() {
    let machine = Machine::new();
    machine.take_away_socket_access();
    fs::write(machine.path.join("fake/group-will-not-help"), "").unwrap();
    let output = machine.run(&["--install-incus"], true);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("after entering incus-admin"));
    assert_eq!(machine.log("sg").lines().count(), 1);
    assert_eq!(machine.log("sudo").matches("apt-get install").count(), 1);
    assert!(machine.home().read_dir().unwrap().next().is_none());
}

#[test]
fn installs_from_zabbly_on_debian_only_after_verifying_the_key() {
    let machine = Machine::new();
    machine.take_away_socket_access();
    fs::write(
        machine.path.join("os-release"),
        "ID=debian\nVERSION_CODENAME=bookworm\n",
    )
    .unwrap();
    machine.tool("apt-cache", "#!/bin/sh\nexit 1\n");
    machine.tool(
        "curl",
        r#"#!/bin/sh
case "$*" in
    *https://pkgs.zabbly.com/key.asc)
        while [ "$1" != -o ]; do shift; done
        printf '%s\n' 'fixture key' >"$2"
        ;;
    *) exec "$TOOLS/base-curl" "$@" ;;
esac
"#,
    );
    machine.tool(
        "gpg",
        r#"#!/bin/sh
printf '%s\n' 'pub:::::::::' 'fpr:::::::::incorrect-fingerprint:'
"#,
    );
    machine.tool("install", "#!/bin/sh\nexit 1\n");
    let result = machine.run(&["--install-incus"], false);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("fingerprint does not match"));
    assert_eq!(machine.log("sudo").trim(), "apt-get update");
    assert!(machine.home().read_dir().unwrap().next().is_none());

    machine.tool(
        "gpg",
        r#"#!/bin/sh
printf '%s\n' 'pub:::::::::' 'fpr:::::::::4EFC590696CB15B87C73A3AD82CC8797C838DCFD:'
"#,
    );
    machine.tool("install", "#!/bin/sh\nexit 0\n");
    assert_success(machine.run(&["--install-incus"], false));
    let elevate = machine.log("sudo");
    assert!(elevate.contains("arca-zabbly-incus.sources"), "{elevate}");
    assert!(
        elevate
            .lines()
            .any(|line| line == "apt-get install -y incus"),
        "{elevate}"
    );
    assert!(!elevate.contains("bookworm-backports"), "{elevate}");
}
