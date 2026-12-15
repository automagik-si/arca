//! `templates install [--config <file>] [--replace]`: puts the shipped service templates in `<stateDir>/templates`, each
//! template's JSON together with the script its entrypoint or its first boot reads. The files are the repository's `templates/` as this build
//! holds them, so no checkout is needed and a template never arrives without its script.
//!
//! A file that is missing is written. A file that is already the shipped one is left. A file that is, byte for byte, a
//! version an earlier release shipped ([`EARLIER`]) is brought up to this release's and named under `replaced`: nobody
//! edited it, so nothing of the owner's is lost, and a node keeps no template an upgrade has since fixed. Any other file
//! that differs is kept, since it is the owner's edit, unless `--replace` is given. A template the owner added under
//! another name is never touched.
//!
//! A template and the script it reads move together. Where the owner edited one of them, the other is kept as it is too,
//! though it is an earlier shipped version: a new template is never paired with a script it was not shipped with.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use serde_json::{Value, json};

use crate::{Failure, Flags};

macro_rules! shipped {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../templates/", $name)))),*]
    };
}

/// Every file a shipped template needs on a node: each template's JSON and the script its entrypoint or first boot names. The image build
/// inputs (`automagik.build.sh`, `automagik-dsh/`) are used from a checkout and are not installed.
pub const SHIPPED: &[(&str, &str)] = shipped![
    "alex.json",
    "arca-edge.json",
    "arca-edge.sh",
    "automagik-server.json",
    "automagik-workspace.json",
    "automagik-workspace.sh",
    "automagik.json",
    "cloudflare-tunnel.json",
    "garage.json",
    "github-runner-pool.json",
    "github-runner-pool.sh",
    "gitlab-runner-pool-large.json",
    "gitlab-runner-pool.json",
    "gitlab-runner-pool.sh",
    "gitlab.json",
    "gitlab.sh",
    "nats-cluster.json",
    "nats-cluster.sh",
    "nats-primary.json",
    "nats-replica.json",
    "nats-replica.sh",
    "nats.json",
    "nats.sh",
    "omni-api.json",
    "postgres-autopg-replica.json",
    "postgres-autopg.json",
    "postgres-autopg.sh",
    "tailscale.json",
    "tailscale.sh",
    "workit.json",
    "workspace-vm.json",
];

/// The versions of [`SHIPPED`] files that earlier releases shipped and this one changed: each file's name and the
/// SHA-256 of its whole content. An installed file that matches one is replaced without `--replace`.
///
/// **When a release changes a shipped file, add the hash of the version the previous release shipped** (`git show
/// v<previous>:templates/<name> | sha256sum`). A test checks the list against the release tags where the checkout has
/// them. A hash is of a file exactly as a release shipped it, so an owner's edit never matches one.
pub const EARLIER: &[(&str, &str)] = &[
    // 0.139.0, before the Alex image update to sha-1837433.
    (
        "alex.json",
        "1b99efb5af7ff7d28d55f044b09d50152839353b794c487b5cef9cb4606d0b94",
    ),
    (
        "workit.json",
        "0d57460189a62565d37e0621e93e7ccc2cf288e94829e815ed5c49146bf534b1",
    ),
    (
        "arca-edge.json",
        "7e351760a688bb61d5ec4f0f9514c3d3418f906453ea5e88c9cc6050f60e0886",
    ),
    (
        "tailscale.json",
        "88d4b9c99765a7c4687fa3939895dd3b7bec3996733c13ad781686ab482eeedb",
    ),
    (
        "cloudflare-tunnel.json",
        "fe64802f813715590fc64b67d487e34fde08f6f22d1176870c2a4543da0848a5",
    ),
    (
        "omni-api.json",
        "5f080e2b0642a758a34d7192a38d2b9c609df319d7d01ad2a2acd58c7b6e93ac",
    ),
    // 0.39.0-0.89.0 (JSON) and 0.14.0-0.89.0 (script), before PostgreSQL streaming replication.
    (
        "postgres-autopg.json",
        "c35d47bfa89d784b4d1e9b88d1296303460e54ee79f36e4c54fe50217a9a1055",
    ),
    (
        "postgres-autopg.sh",
        "c43cdb4aeabdf58def761cbe2f814df95fb239dbd65bfa18486ce6aa4738dca2",
    ),
    // Post-0.63.0 Cloudflare tunnel template, before the edge image shipped embedded Tailscale.
    (
        "arca-edge.json",
        "3b5363afd38986acb2cb53e7f8b14a7a45b3d1d1278e83fe8da8e88c57ce58a3",
    ),
    (
        "arca-edge.sh",
        "0ede6b7c01eae8797786cb34d0485bbd741b8022c15299cc348b8eac3710f744",
    ),
    // 0.60.0: before the edge provided an internal HTTP tunnel endpoint.
    (
        "arca-edge.json",
        "8ef8905ac30500699bc459bf1c5c00edbb3cb2fb853563f0965cc75d43c48b2c",
    ),
    // 0.39.0: before the keeper bounded its server lane checks (#299).
    (
        "automagik-workspace.sh",
        "e28da005790e7a67aee85e0877a23162caca4edd7146ea55e2f629660af64591",
    ),
    // 0.37.0: before these templates named an image update health port.
    (
        "arca-edge.json",
        "94c564d8aa5ba2b46282008c569b14d2f64096bf0f93bdd01129238db5f5fad0",
    ),
    (
        "automagik-server.json",
        "9bd4243feb2288ce6c86e1879b90fbf3deb8ba38dcf8fbfa2d90e92ed65473a8",
    ),
    (
        "gitlab.json",
        "b46c0a033f5e6be3dccf87a028ea49d1d3a7e522cc1f352f13cc636a37e48000",
    ),
    (
        "nats-primary.json",
        "730ced8304e539526427086a0c99ab599a101332dd9d5f9f310c23836c94af00",
    ),
    (
        "nats-replica.json",
        "936dedb2e6d5cc9ee68abaff90c676044492771d911f93371ff0171a99675f41",
    ),
    (
        "nats.json",
        "2d43456d23a03db5fe95a51fc85fcb14ed5cb294d892f0076be8d86ca132abd6",
    ),
    (
        "omni-api.json",
        "824e04ab5b3b71c4c75469ee842db093b4a5a0f470975401e0348a14d869d69e",
    ),
    (
        "postgres-autopg.json",
        "5371254f9b91dde56b9abce9594361036cb11b3201e1a644d6216e205a2916f0",
    ),
    // 0.34.0 to 0.35.0: before keyless Tailscale starts waited ten minutes for sign-in.
    (
        "tailscale.sh",
        "21711cabba260ff9994d80164d3ee3d6cc626b3de101c0ee2b9f1c3730be76aa",
    ),
    // 0.35.0: before the workspace disabled memory hotplug.
    (
        "automagik-workspace.json",
        "95e8ebc1b2fe4be6c7d5d42eae97d579ac2fbbc46840cac5c5200b65b827f1b8",
    ),
    // 0.32.0 to 0.33.0: before the edge provided its target and the Cloudflare template named its connector kind.
    (
        "arca-edge.json",
        "56e40fd9a6d77b8c6c35fac7a61575488ef5db044a45177660c682af31ca8a71",
    ),
    (
        "cloudflare-tunnel.json",
        "ab2bbb77cd12d1b4c6fb0bd5a75ee2901552cdfbc01dedbc76b5c5b1ceb611e1",
    ),
    // 0.33.0: before linked targets and optional secrets.
    (
        "tailscale.json",
        "6afdbdaf54a0f91590aa1f1e86cde5c1677a3f8447693e4c69296a28fd868145",
    ),
    (
        "tailscale.sh",
        "5cc08fec28a57c18c16a641239a7cfd98524beaa371da60bfdbc4cc7c87ba38f",
    ),
    // Before the keeper reported how to change settings in place.
    (
        "automagik-workspace.sh",
        "6ac3761917b086391fdd24c6134d1de617c8447564ae7cd4014547758306618a",
    ),
    // Before repository checkout delivery.
    (
        "automagik-workspace.json",
        "666f14f5b4aa401163d9129a5f03c2885aac1806cb567248251f22910f5946db",
    ),
    (
        "automagik-workspace.sh",
        "7bc571143a3c38a66a99be21e7d0bc2fbb874b71a05aa07d88440a53f93a06a9",
    ),
    // 0.33.0: before explicit persistent homes and the required baked pnpm path.
    (
        "automagik-workspace.json",
        "c1a098c97ea945418f3113f4e6a87ff4a5b4c106226dc3d7d53adcb8a91e4bea",
    ),
    (
        "automagik-workspace.sh",
        "1cc3119c26c9a7b16c97cdf8be1f271494433229e582c0ffb87d00125e3c1cf5",
    ),
    // 0.1.0-alpha.7 to 0.14.0: before its image's name carried the inputs it is built from.
    (
        "automagik.json",
        "30f523e2af19a201266be29b8d38f331b19fce42af698d047ddbc4286c14f7ab",
    ),
    // 0.15.0: named its image after the DSH lockfile and harness, not every input its build pins.
    (
        "automagik.json",
        "6c6998f5908b506131de8d1ce617db34d70aa70c7b1baecc738600ecc55d7b20",
    ),
    // 0.1.0-alpha.7 to 0.16.0: Automagik 3.95.0, before it pinned Automagik's release 3.136.4.
    (
        "automagik-server.json",
        "b080f0b2a51d50c8b052bdc6075385b6fb177ca6a82757ea6ac63127cba07819",
    ),
    // 0.8.0 and 0.9.0.
    (
        "automagik-workspace.json",
        "658fc9eb7fc4337cea1fcf891c4fe3db124b973ce5ec0bcebef1a97ebba64085",
    ),
    // 0.10.0 to 0.16.0: the server build of commit 5fe0be6, before it pinned Automagik's release 3.136.4.
    (
        "automagik-workspace.json",
        "d30cf55d0c3de85be17a4e726aefd5018213d2bb4e5798b97837cbda826f22a9",
    ),
    // 0.32.0: before memberRunner.
    (
        "automagik-workspace.json",
        "3c2fea0f86a274aba33ef9bddc9285523d6d515705f944ce5104527cdef492a4",
    ),
    // 0.32.0: before the member runner.
    (
        "automagik-workspace.sh",
        "8cdcf3d1403c4c130edaf95efd7024a67dc8ca9ba9503d54b3c298ec4efc5b50",
    ),
    // 0.36.0 to 0.38.0: the workspace template pinned Automagik 3.146.5.
    (
        "automagik-workspace.json",
        "81fbec6b91da5492de5b71357260a2a5314fb8d51d1bccc84a4e1e804816d883",
    ),
    // 0.35.0 to 0.38.0: before the keeper followed the server lane.
    (
        "automagik-workspace.sh",
        "6ac3761917b086391fdd24c6134d1de617c8447564ae7cd4014547758306618a",
    ),
    // 0.17.0 to 0.30.0: Automagik's release 3.136.4, and accessEmails a list only.
    (
        "automagik-workspace.json",
        "4ca51bf0d82dfc9e319fc63c43a863883cd9b273ae5e0e7deaec1941c73dedca",
    ),
    // 0.17.0 to 0.30.0: before it took accessEmails as text and checked the server image's build provenance.
    (
        "automagik-workspace.sh",
        "f1d027aae081bed0f3c65089362f34fb80597a69b6b7c930a0af60400faa9189",
    ),
    // 0.14.0 to 0.16.0: before it said that the gate's files are the same in release 3.136.4.
    (
        "automagik-workspace.sh",
        "824ccac3cd627b5341918f0f025a7a82ec0152bb76e99ad84f11e13b112ddd6d",
    ),
    // 0.8.0 to 0.13.0: its keeper took the stop signal in the process that kept the workspace, where bash 5.2 can
    // lose it.
    (
        "automagik-workspace.sh",
        "8653ffd10e0c6962306818e74cfdfdd1b18f3d20828cae7eba17d6f47a801b90",
    ),
    // 0.8.0 to 0.13.0: before it stated that maxSlots is at least the number of classes.
    (
        "github-runner-pool.json",
        "637dc24185c7c301c45ed92a2b2b7ac94b78db3de2a9e2ab7d7f12d03af9c63c",
    ),
    // 0.8.0 to 0.12.0: before a pool obeyed a stop in every loop.
    (
        "github-runner-pool.sh",
        "b092ba0ec712f9a90cd3ed2c8fa6cac24e70de27c519e0c7ec09a952a4b502e2",
    ),
    // 0.13.0: before each pass looked at every slot once.
    (
        "github-runner-pool.sh",
        "0c41006927d037d304ba27c26aad983616f1178bf8d42b246f8d7b0817015bb4",
    ),
    // 0.9.0 to 0.12.0: the same.
    (
        "gitlab-runner-pool.sh",
        "9792af0cb048e8efcce28859eb4e4063ba479d52675d6cd074bef7954ac5204f",
    ),
    // 0.30.0 to 0.37.0: before fresh job stores, dedicated CPUs, LXCFS mounts and the memory ceiling setting.
    (
        "github-runner-pool.json",
        "47cd6ead1a7fcdd907d188a932e07f4fbf44d79656798695d9365c0c17fd0684",
    ),
    (
        "github-runner-pool.sh",
        "7cc2cde111624ad8483546fc43a14b3b1f278a7d38e59a84d9bcd4a1b1cb902d",
    ),
    // 0.14.0 to 0.29.0: before the runner image was built with aptPackages added.
    (
        "github-runner-pool.json",
        "abf7616b2aa1c1c6f6a0f4a293136c24679b4803c5cf2e5c07ec94e2221546d5",
    ),
    (
        "github-runner-pool.sh",
        "640b97d0bb914daf9ef2c8ea58276de6bd6bd71035d1f63a7057ba8843e1d7b0",
    ),
    // 0.13.0: its controller took the stop signal in the process that ran the pool, where bash 5.2 can lose it.
    (
        "gitlab-runner-pool.sh",
        "e92d6a12e269866a0e9f89e1523bb428ead6d75d2cab6fb267d71f88f2c401f7",
    ),
    // 0.9.0 to 0.13.0: before the two GitLab pool templates stated what must hold between their settings.
    (
        "gitlab-runner-pool.json",
        "1651abb14c9ad97201f14e726613ace48bb7c69a64d53f7963f700277ff6e8ad",
    ),
    (
        "gitlab-runner-pool-large.json",
        "599fe3c71523641778520f7a0ee21fc59e4c17ac1d82216a5c1922d7139bf789",
    ),
    // 0.1.0-alpha.7 to 0.12.0: it declared POSTGRES_PASSWORD and did not make it, so a create came up stopped.
    (
        "postgres-autopg.json",
        "9d3740130e5a2a0eb48eeb733272ee425a09341bea197a09f74bedbd21db9187",
    ),
    // 0.13.0 to 0.20.0: before it kept the database on a data volume.
    (
        "postgres-autopg.json",
        "c72e64e193b0cbd0c9e486e2b894f84da3515509e3e3c1ff0cd3dbb00d9e2a0d",
    ),
    // 0.23.0 to 0.29.0: before it said runTmpfs: false, which keeps the socket directory its image makes in /run.
    (
        "postgres-autopg.json",
        "94b4e58c4f37f4387a973257067268e28e7cb5e6a63cec9146a74938ebed8868",
    ),
    // 0.1.0-alpha.7 to 0.22.0: before it kept JetStream's files on a data volume.
    (
        "nats.json",
        "f68486a9d336a275162aa5ceeea9d8e7c1e8d2fd70757faedc58b6c2f05797c3",
    ),
    // 0.23.0 to 0.25.0: before it wrote a configuration of its own (a leaf node listener, monitoring, every message fsynced) and moved to NATS 2.14.
    (
        "nats.json",
        "8a30f73a3c9010e69af082ccd64c4e182f2311e82e5776db8922755f8152939c",
    ),
    // 0.1.0-alpha.7 to 0.20.0: before it kept the media it stores on a data volume.
    (
        "omni-api.json",
        "f198fee6283e93753dfc140b788759bce8eb78bc417386c979d9445c8b4a45b3",
    ),
    // 0.23.0 to 0.29.0: before its description said that a create or an update may name any build of its image.
    (
        "omni-api.json",
        "3e4c94586ec70774e27cb8b82254c491b40238f3bf749521975a8eafcab809a2",
    ),
    // 0.1.0-alpha.7 to 0.12.0.
    (
        "postgres-autopg.sh",
        "955bd33f4123a6e62b2aaf4f2d91308a5d3888a2142eb2919447684586399c2e",
    ),
    // 0.13.0: its message for a missing password named `--replace`, which an unedited template no longer needs.
    (
        "postgres-autopg.sh",
        "226293b22c4dc25d1e207d738538170217f531293c15e19065ce2a319897a750",
    ),
];

/// What one installed file is, beside the shipped one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// It is not there.
    Missing,
    /// It is the shipped file.
    Current,
    /// It is a version an earlier release shipped, unedited.
    Earlier,
    /// It differs from every shipped version: the owner's edit.
    Edited,
}

/// The files that move together: each shipped template with every shipped script its text names. Two templates that
/// name the same script are one group.
fn groups() -> Vec<Vec<&'static str>> {
    let mut groups: Vec<Vec<&'static str>> = Vec::new();
    for (name, text) in SHIPPED.iter().filter(|(name, _)| name.ends_with(".json")) {
        let mut group: Vec<&'static str> = vec![name];
        group.extend(SHIPPED.iter().map(|(script, _)| *script).filter(|script| {
            !script.ends_with(".json") && text.contains(&format!("\"{script}\""))
        }));
        // Whatever shares a file with it is the same group.
        let (shared, apart): (Vec<_>, Vec<_>) = groups
            .into_iter()
            .partition(|other| other.iter().any(|file| group.contains(file)));
        groups = apart;
        for other in shared {
            for file in other {
                if !group.contains(&file) {
                    group.push(file);
                }
            }
        }
        groups.push(group);
    }
    groups
}

pub fn install(flags: &Flags) -> Result<Option<Value>, Failure> {
    // With --replace a template the owner edited is overwritten, so the node is named whole before it is.
    let does = if flags.switch("replace") {
        crate::Does::Removes
    } else {
        crate::Does::Acts
    };
    let (_, cfg) = crate::load_config_to(flags, does)?;
    install_into(&cfg.state_dir.join("templates"), flags.switch("replace")).map(Some)
}

/// Installs [`SHIPPED`] into `dir`, which is made (mode 0700) when it is missing. Answers the directory and each file's
/// name under `installed` (it was missing, or `replace` overwrote an edit), `unchanged`, `kept` (it differs and stays)
/// or `replaced` (it was an earlier release's own file, unedited, and is now this release's).
pub fn install_into(dir: &Path, replace: bool) -> Result<Value, Failure> {
    install_with(dir, replace, &mut |from, to| fs::rename(from, to))
}

/// [`install_into`], with the step that puts one written file in its place given by the caller: the tests make it
/// fail part-way.
fn install_with(
    dir: &Path,
    replace: bool,
    put: &mut dyn FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<Value, Failure> {
    let failed =
        |what: &str, error: std::io::Error| Failure::Runtime(format!("{what} ({})", error.kind()));
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(Failure::Refused(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|error| failed("the templates directory cannot be made", error))?,
        Err(error) => return Err(failed("the templates directory cannot be read", error)),
    }
    // What is there, before anything is written.
    let mut held = Vec::with_capacity(SHIPPED.len());
    for (name, text) in SHIPPED {
        let path = dir.join(name);
        held.push(match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_file() => {
                return Err(Failure::Refused(format!(
                    "{} is not a regular file; it is left alone and nothing is installed",
                    path.display()
                )));
            }
            Ok(_) => {
                let bytes = fs::read(&path)
                    .map_err(|error| failed("an installed template cannot be read", error))?;
                if bytes == text.as_bytes() {
                    Held::Current
                } else {
                    let digest = arca_kernel::canon::Digest::of(&bytes).to_hex();
                    if EARLIER
                        .iter()
                        .any(|(earlier, hash)| earlier == name && *hash == digest)
                    {
                        Held::Earlier
                    } else {
                        Held::Edited
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Held::Missing,
            Err(error) => return Err(failed("an installed template cannot be read", error)),
        });
    }
    let state = |name: &str| {
        SHIPPED
            .iter()
            .position(|(shipped, _)| *shipped == name)
            .map(|at| held[at])
    };
    // A file the owner edited holds its whole group as it is: the earlier shipped files beside it are kept too.
    let edited_groups: Vec<Vec<&'static str>> = groups()
        .into_iter()
        .filter(|group| group.iter().any(|file| state(file) == Some(Held::Edited)))
        .collect();
    let beside_an_edit = |name: &str| edited_groups.iter().any(|group| group.contains(&name));

    let (mut installed, mut unchanged, mut kept, mut replaced) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut to_write = Vec::new();
    for ((name, text), held) in SHIPPED.iter().zip(&held) {
        let path = dir.join(name);
        match held {
            Held::Current => {
                unchanged.push(*name);
                continue;
            }
            Held::Edited if !replace => {
                kept.push(*name);
                continue;
            }
            Held::Earlier if !replace && beside_an_edit(name) => {
                kept.push(*name);
                continue;
            }
            Held::Missing | Held::Edited | Held::Earlier => {}
        }
        to_write.push((*name, *text, path, *held == Held::Earlier));
    }

    // Every file is written beside its place first, and only then is each put in its place, so a reader never sees
    // half a file, and a write that fails (a full disk) fails before anything has changed. What is left is the
    // moment between two renames: a failure there has already put some files in place, and it names them.
    let scratch_of = |name: &str| dir.join(format!(".{name}.{}.tmp", std::process::id()));
    for (at, (name, text, _, _)) in to_write.iter().enumerate() {
        let scratch = scratch_of(name);
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&scratch)
            .and_then(|mut file| {
                file.write_all(text.as_bytes())?;
                file.sync_all()
            });
        if let Err(error) = written {
            // Only what this run made is taken away: a file that was already there under that name is not ours.
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                let _ = fs::remove_file(&scratch);
            }
            for (earlier, _, _, _) in &to_write[..at] {
                let _ = fs::remove_file(scratch_of(earlier));
            }
            return Err(Failure::Runtime(format!(
                "a template cannot be written ({}). Nothing was put in place: every installed template is as it was",
                error.kind()
            )));
        }
    }
    for (at, (name, _, path, earlier)) in to_write.iter().enumerate() {
        if let Err(error) = put(&scratch_of(name), path) {
            for (later, _, _, _) in &to_write[at..] {
                let _ = fs::remove_file(scratch_of(later));
            }
            let done: Vec<&str> = to_write[..at].iter().map(|(name, _, _, _)| *name).collect();
            return Err(Failure::Runtime(if done.is_empty() {
                format!(
                    "a template cannot be put in place ({}). Nothing was put in place: every installed template is as it was",
                    error.kind()
                )
            } else {
                format!(
                    "a template cannot be put in place ({}). Already put in place by this run: {}. The rest are as they were, so a template and the script it reads may be of two releases until this is run again, which finishes it",
                    error.kind(),
                    done.join(", ")
                )
            }));
        }
        if *earlier {
            replaced.push(*name);
        } else {
            installed.push(*name);
        }
    }
    Ok(json!({
        "dir": dir.display().to_string(),
        "installed": installed,
        "unchanged": unchanged,
        "kept": kept,
        "replaced": replaced,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arca-templates-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("a scratch directory");
        dir
    }

    #[test]
    fn installs_a_postgres_hot_standby_with_its_read_only_link() {
        let dir = scratch("postgres-replica");
        let report = install_into(&dir, false).unwrap();
        assert!(
            report["installed"]
                .as_array()
                .unwrap()
                .contains(&json!("postgres-autopg-replica.json"))
        );
        assert!(
            report["installed"]
                .as_array()
                .unwrap()
                .contains(&json!("postgres-autopg.sh"))
        );
        let primary = crate::service::load_template(&dir, "postgres-autopg").unwrap();
        let replica = crate::service::load_template(&dir, "postgres-autopg-replica").unwrap();
        assert_eq!(replica.digest, primary.digest);
        assert_eq!(replica.ports, [5433]);
        assert_eq!(replica.health.as_ref().unwrap().port, 5433);
        assert_eq!(
            replica.provides.as_ref().unwrap()["env"],
            json!({"DATABASE_READ_URL": "postgresql://app:{{secret:POSTGRES_PASSWORD}}@{{host}}:{{port}}/app"})
        );

        let secrets = dir.join("secrets");
        let (env, starts) = crate::service::environment(
            &primary,
            "primary",
            "primary",
            "192.0.2.10",
            "192.0.2.1",
            &secrets,
        )
        .unwrap();
        assert!(starts);
        assert_eq!(
            env.keys().map(String::as_str).collect::<Vec<_>>(),
            ["POSTGRES_PASSWORD"]
        );
        let set_secret = |owner, key, value| {
            let path = crate::service::secret_file(&secrets, owner, key).unwrap();
            crate::service::write_secret(&path, value).unwrap();
        };
        let app_val = "fixture-app";
        let repl_val = "fixture-repl";
        set_secret("primary", "POSTGRES_REPLICA_SUBNET", "192.0.2.0/24");
        set_secret("primary", "POSTGRES_REPLICATION_PASSWORD", repl_val);
        let (env, starts) = crate::service::environment(
            &primary,
            "primary",
            "primary",
            "192.0.2.10",
            "192.0.2.1",
            &secrets,
        )
        .unwrap();
        assert!(starts);
        assert!(env.contains_key("POSTGRES_REPLICA_SUBNET"));
        assert!(env.contains_key("POSTGRES_REPLICATION_PASSWORD"));

        let (_, starts) = crate::service::environment(
            &replica,
            "replica",
            "replica",
            "192.0.2.11",
            "192.0.2.1",
            &secrets,
        )
        .unwrap();
        assert!(!starts);
        set_secret("replica", "POSTGRES_PASSWORD", app_val);
        set_secret("replica", "POSTGRES_PRIMARY_HOST", "primary.example");
        set_secret("replica", "POSTGRES_REPLICATION_PASSWORD", repl_val);
        let (env, starts) = crate::service::environment(
            &replica,
            "replica",
            "replica",
            "192.0.2.11",
            "192.0.2.1",
            &secrets,
        )
        .unwrap();
        assert!(starts);
        assert_eq!(env["POSTGRES_ROLE"], "replica");
        assert_eq!(env["POSTGRES_PORT"], "5433");
        assert!(!env.contains_key("POSTGRES_PRIMARY_PORT"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn postgres_entrypoint_shell_suite() {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/postgres-autopg.sh");
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/postgres-autopg.sh");
        let output = std::process::Command::new("sh")
            .arg(fixture)
            .arg(script)
            .output()
            .expect("the entrypoint test runs");
        assert!(
            output.status.success(),
            "entrypoint test failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// A step that fails between two files has already put some in place. It says which, and that a template and its
    /// script may be of two releases until the next run; it leaves no half-written file behind; and the next run
    /// finishes the work.
    #[test]
    fn a_failure_part_way_names_what_is_already_in_place_and_the_next_run_finishes() {
        let dir = scratch("part-way").join("templates");
        let mut calls = 0;
        let refused = install_with(&dir, false, &mut |from, to| {
            calls += 1;
            if calls == 3 {
                return Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
            }
            fs::rename(from, to)
        });
        let Err(Failure::Runtime(why)) = refused else {
            panic!("the step fails");
        };
        let (first, second) = (SHIPPED[0].0, SHIPPED[1].0);
        assert_eq!(
            why,
            format!(
                "a template cannot be put in place ({}). Already put in place by this run: {first}, {second}. The rest are as they were, so a template and the script it reads may be of two releases until this is run again, which finishes it",
                std::io::ErrorKind::StorageFull
            )
        );
        // The two it names are there, whole; nothing else is, and no file written beside its place is left.
        assert_eq!(names(&dir), [first, second]);
        assert_eq!(
            fs::read_to_string(dir.join(first)).expect("the file"),
            SHIPPED[0].1
        );

        let finished = install_into(&dir, false).expect("the next run");
        assert_eq!(finished["unchanged"], json!([first, second]));
        assert_eq!(
            finished["installed"].as_array().map(Vec::len),
            Some(SHIPPED.len() - 2)
        );
    }

    /// A step that cannot write one of its files has changed nothing yet, and says so.
    #[test]
    fn a_file_that_cannot_be_written_stops_the_step_before_anything_is_put_in_place() {
        let dir = scratch("unwritten").join("templates");
        fs::create_dir_all(&dir).expect("the templates directory");
        // The place a later file would be written to is taken by something that is not this run's.
        let taken = dir.join(format!(".{}.{}.tmp", SHIPPED[4].0, std::process::id()));
        fs::write(&taken, "not this run's").expect("a file in the way");
        let Err(Failure::Runtime(why)) = install_into(&dir, false) else {
            panic!("the step fails");
        };
        assert!(
            why.starts_with("a template cannot be written (")
                && why.ends_with("Nothing was put in place: every installed template is as it was"),
            "{why}"
        );
        assert_eq!(
            names(&dir),
            [taken.file_name().expect("a name").to_string_lossy()],
            "no template was put in place, the four files written before it were taken away, and the file in the way is left"
        );
        assert_eq!(
            fs::read_to_string(&taken).expect("the file in the way"),
            "not this run's"
        );
    }
}
