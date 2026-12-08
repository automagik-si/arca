//! A runner pool's settings: where its runners register on GitHub, the machines it may hold at once, and its size
//! classes, each chosen by the labels a job's `runs-on` names.

use serde::Deserialize;

/// The guest's default folders, one per line: the work folder, then the runner's own folder. They live in a text file
/// beside the guest script so that each one is, whole, a line of the product's sources, which is what the portable
/// build's check for build-machine paths accepts (two Rust literals would sit side by side in the binary as one string).
const GUEST_DEFAULTS: &str = include_str!("../guest/defaults");

fn guest_default(line: usize) -> &'static str {
    GUEST_DEFAULTS.lines().nth(line).unwrap_or_default()
}

/// The default work folder, `/home/runner/work`: the workspace is `<work folder>/<repo>/<repo>`, as on GitHub's own
/// runners.
pub fn work_folder() -> &'static str {
    guest_default(0)
}

/// The default runner folder in the image, `/home/runner/actions-runner`.
pub fn runner_folder() -> &'static str {
    guest_default(1)
}

/// One pool.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[serde(bound(deserialize = "L: Default + Deserialize<'de>"))]
pub struct PoolConfig<L = LauncherKind> {
    /// The pool's name: a plain name, unique on the node. Machines carry it in their mark.
    pub name: String,
    /// The signer's binding: the GitHub organisation (or installation) whose credential the pool uses.
    pub binding: String,
    /// The organisation's address, such as `https://github.com/acme`. Only a pool that signs in with a token of its
    /// own needs it; the signer knows its binding's organisation.
    #[serde(default)]
    pub url: Option<String>,
    /// The runner group the scale sets live in. It decides which repositories may send jobs here. Absent, the group
    /// the signer made for the binding's repositories.
    #[serde(default)]
    pub runner_group_id: Option<u64>,
    /// What the pool may hold at once, across all its classes.
    pub budget: Budget,
    /// The size classes. Each is one scale set on GitHub.
    pub classes: Vec<ClassConfig>,
    /// What makes the job machines: Incus virtual machines (the default) or Firecracker microVMs restored from a
    /// snapshot per class.
    #[serde(default)]
    pub launcher: L,
    /// The Firecracker launcher's settings, needed with `launcher: "firecracker"`.
    #[serde(default)]
    pub firecracker: Option<FirecrackerConfig>,
    /// The Incus project the machines are made in (the Incus launcher).
    #[serde(default)]
    pub project: String,
    /// The runner image: `arca-runner-image-<tag>/image`, the stopped machine `images/github-runner/build.sh` kept and
    /// its snapshot, or `arca-runner-image-<tag>`, the image it published. Any image alias or fingerprint, or
    /// `<instance>/<snapshot>` of a stopped instance in the pool's project, works the same way (the Incus launcher).
    #[serde(default)]
    pub image: String,
    /// The profiles of every machine, in order; empty takes the project's `default`. A profile's `eth0` is replaced by
    /// the card Arca gives every machine; a profile that gives any other card makes every create fail.
    #[serde(default)]
    pub profiles: Vec<String>,
    /// An existing bridge the machines' card is on; absent, the pool's own bridge, which Arca makes at the pool's start
    /// and deletes with the pool. The card is Arca's, not a profile's: MAC, IPv4 and IPv6 filtering, nothing inbound,
    /// and the pool's ACL, which rejects the bridge's whole subnet, the node's service subnet, the private ranges, the
    /// tailnet range and the host's addresses and lets the rest of the internet out.
    #[serde(default)]
    pub network: Option<String>,
    /// The storage pool of the machines' root disks, needed for a class with `diskGiB`.
    #[serde(default)]
    pub storage_pool: Option<String>,
    /// Where the runner program is installed in the image.
    #[serde(default = "default_runner_dir")]
    pub runner_dir: String,
    /// The runner's work folder. The workspace is `<workFolder>/<repo>/<repo>`.
    #[serde(default = "default_work_folder")]
    pub work_folder: String,
    /// How long, in days, a job's logs are kept on the host.
    #[serde(default = "default_log_days")]
    pub log_days: u32,
}

/// Which launcher makes a pool's machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LauncherKind {
    Incus,
    Firecracker,
}

impl LauncherKind {
    /// Chooses the launcher for a pool whose config omits it.
    pub fn default_for_node(has_incus: bool) -> Self {
        if has_incus {
            Self::Incus
        } else {
            Self::Firecracker
        }
    }
}

impl Default for LauncherKind {
    fn default() -> Self {
        Self::default_for_node(true)
    }
}

/// A launcher choice before the node default has been applied.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "LauncherKind")]
pub struct UnresolvedLauncher(Option<LauncherKind>);

impl From<LauncherKind> for UnresolvedLauncher {
    fn from(launcher: LauncherKind) -> Self {
        Self(Some(launcher))
    }
}

impl PoolConfig<UnresolvedLauncher> {
    /// Resolves an omitted launcher from the node while preserving an explicit choice.
    pub fn resolve_launcher(self, has_incus: bool) -> PoolConfig {
        let Self {
            name,
            binding,
            url,
            runner_group_id,
            budget,
            classes,
            launcher,
            firecracker,
            project,
            image,
            profiles,
            network,
            storage_pool,
            runner_dir,
            work_folder,
            log_days,
        } = self;
        PoolConfig {
            name,
            binding,
            url,
            runner_group_id,
            budget,
            classes,
            launcher: launcher
                .0
                .unwrap_or_else(|| LauncherKind::default_for_node(has_incus)),
            firecracker,
            project,
            image,
            profiles,
            network,
            storage_pool,
            runner_dir,
            work_folder,
            log_days,
        }
    }
}

/// The Firecracker launcher's settings (`docs/RUNNERS.md`, "The Firecracker launcher").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirecrackerConfig {
    /// The pool's jail UID range number. The original pool uses range 0.
    #[serde(default)]
    pub uid_range: u32,
    /// The guest kernel: a file name in the root helper's image folder.
    pub kernel: String,
    /// The ext4 root file `images/firecracker/rootfs.sh` made: a file name in the same folder.
    pub rootfs: String,
    /// The private range the job machines' `/30`s are taken from.
    pub subnet: String,
    /// The DNS servers a job machine asks: public ones, since a job reaches no private address.
    #[serde(default = "default_dns")]
    pub dns: Vec<String>,
    /// The root helper's command line before its arguments.
    #[serde(default = "default_helper")]
    pub helper: Vec<String>,
}

fn default_dns() -> Vec<String> {
    vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
}

fn default_helper() -> Vec<String> {
    vec!["arca-fc-helper".to_string()]
}

/// The most a pool holds at once. A machine counts its full size from its create to its delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Budget {
    pub cpu: u32,
    #[serde(deserialize_with = "mib")]
    pub memory: u64,
}

/// One size class: the labels its jobs ask for and the machine each of them gets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClassConfig {
    /// The labels, chosen by the person. A job whose `runs-on` names these lands in this class. The first one names
    /// the scale set.
    pub labels: Vec<String>,
    pub cpu: u32,
    /// Memory, such as `16GiB` or `512MiB`; held as MiB.
    #[serde(deserialize_with = "mib")]
    pub memory: u64,
    /// The root disk's size in GiB; absent keeps the image's.
    #[serde(default, rename = "diskGiB")]
    pub disk_gib: Option<u64>,
    /// Booted machines with an idle registered runner kept ready, so a job starts without a boot.
    #[serde(default)]
    pub warm: u32,
    /// The most machines of this class at once.
    pub max: u32,
}

impl ClassConfig {
    /// The scale set's name on GitHub: the first label.
    pub fn scale_set_name(&self) -> &str {
        self.labels.first().map_or("", String::as_str)
    }
}

impl PoolConfig {
    /// Every rule a pool's settings must keep, with the first one broken named.
    pub fn check(&self) -> Result<(), String> {
        if !plain(&self.name) {
            return Err("a pool's name is a plain name".to_string());
        }
        match self.launcher {
            LauncherKind::Incus => {
                if !plain(&self.project) || self.image.is_empty() {
                    return Err("an Incus pool names a plain project and an image".to_string());
                }
            }
            LauncherKind::Firecracker => self.check_firecracker()?,
        }
        if self
            .url
            .as_ref()
            .is_some_and(|url| !url.starts_with("https://"))
        {
            return Err("a pool's url is an https address".to_string());
        }
        if self.classes.is_empty() {
            return Err("a pool has at least one class".to_string());
        }
        if self.budget.cpu == 0 || self.budget.memory == 0 {
            return Err("a pool's budget has CPUs and memory".to_string());
        }
        let mut names = std::collections::BTreeSet::new();
        for class in &self.classes {
            if class.labels.is_empty() || class.labels.iter().any(|label| !label_ok(label)) {
                return Err(
                    "a class names at least one label, each of letters, digits, '-', '_' or '.'"
                        .to_string(),
                );
            }
            if !names.insert(class.scale_set_name().to_ascii_lowercase()) {
                return Err("two classes share a first label".to_string());
            }
            if class.cpu == 0 || class.memory == 0 {
                return Err("a class has CPUs and memory".to_string());
            }
            if class.cpu > self.budget.cpu || class.memory > self.budget.memory {
                return Err("a class is larger than the pool's budget".to_string());
            }
            if class.disk_gib.is_some() && self.storage_pool.is_none() {
                return Err("a class with diskGiB needs the pool's storagePool".to_string());
            }
            if class.warm > class.max {
                return Err("a class keeps more warm machines than its max".to_string());
            }
        }
        if !self.work_folder.starts_with('/') || !self.runner_dir.starts_with('/') {
            return Err("runnerDir and workFolder are absolute paths".to_string());
        }
        Ok(())
    }
}

impl PoolConfig {
    fn check_firecracker(&self) -> Result<(), String> {
        let firecracker = self
            .firecracker
            .as_ref()
            .ok_or("a pool with launcher firecracker has a firecracker section")?;
        if firecracker.uid_range >= crate::firecracker::helper::POOLS {
            return Err("firecracker's uidRange is from 0 to 255".to_string());
        }
        let file = |name: &str| {
            !name.is_empty()
                && !name.starts_with('.')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        };
        if !file(&firecracker.kernel) || !file(&firecracker.rootfs) {
            return Err(
                "firecracker's kernel and rootfs are file names of the helper's image folder"
                    .to_string(),
            );
        }
        let subnet = crate::firecracker::helper::Subnet::parse(&firecracker.subnet)?;
        let machines: u32 = self.classes.iter().map(|class| class.max).sum();
        if subnet.slots() < machines + self.classes.len() as u32 {
            return Err(format!(
                "firecracker's subnet {subnet} holds {} machines, fewer than the classes' max and their snapshots",
                subnet.slots()
            ));
        }
        if firecracker.dns.is_empty()
            || firecracker.dns.iter().any(|server| {
                server.parse::<std::net::Ipv4Addr>().map_or(true, |ip| {
                    ip.is_private() || ip.is_loopback() || ip.is_link_local()
                })
            })
        {
            return Err(
                "firecracker's dns are public IPv4 addresses: a job reaches no private one"
                    .to_string(),
            );
        }
        if firecracker.helper.is_empty() {
            return Err("firecracker's helper names a command".to_string());
        }
        for class in &self.classes {
            if class.disk_gib.is_some() {
                return Err(
                    "a Firecracker class keeps the root file's size: diskGiB is not supported"
                        .to_string(),
                );
            }
            if class.cpu > 1 && class.cpu % 2 == 1 || class.cpu > 32 {
                return Err(
                    "a Firecracker class has 1 or an even number of CPUs, up to 32".to_string(),
                );
            }
        }
        Ok(())
    }
}

fn default_runner_dir() -> String {
    runner_folder().to_string()
}

fn default_work_folder() -> String {
    work_folder().to_string()
}

fn default_log_days() -> u32 {
    7
}

fn plain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 63
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn label_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 100
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// A size such as `16GiB`, `512MiB` or `2TiB`, as MiB.
pub fn parse_mib(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit())?);
    let number: u64 = number.parse().ok()?;
    let factor = match unit {
        "MiB" => 1,
        "GiB" => 1024,
        "TiB" => 1024 * 1024,
        _ => return None,
    };
    number.checked_mul(factor).filter(|mib| *mib > 0)
}

fn mib<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_mib(&text)
        .ok_or_else(|| serde::de::Error::custom("a size is a whole number of MiB, GiB or TiB"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn example() -> serde_json::Value {
        json!({
            "name": "acme",
            "binding": "acme-org",
            "url": "https://github.com/acme",
            "runnerGroupId": 3,
            "budget": { "cpu": 16, "memory": "64GiB" },
            "project": "arcak-runners",
            "image": "arca-runner-image-ubuntu24-20261111-370/image",
            "classes": [
                { "labels": ["acme-4vcpu-ubuntu-2404"], "cpu": 4, "memory": "16GiB", "warm": 1, "max": 4 },
                { "labels": ["acme-2vcpu-ubuntu-2404"], "cpu": 2, "memory": "8GiB", "max": 4 }
            ]
        })
    }

    #[test]
    fn a_pool_reads_and_checks() {
        let pool: PoolConfig = serde_json::from_value(example()).expect("a pool");
        pool.check().expect("valid");
        assert_eq!(pool.classes[0].memory, 16 * 1024);
        assert_eq!(pool.classes[0].scale_set_name(), "acme-4vcpu-ubuntu-2404");
        assert_eq!(pool.work_folder, "/home/runner/work");
        assert_eq!(pool.log_days, 7);
        assert_eq!(pool.network, None, "the pool's own bridge");
        let mut value = example();
        value["network"] = json!("ci-br0");
        let pool: PoolConfig = serde_json::from_value(value).expect("a pool");
        assert_eq!(pool.network.as_deref(), Some("ci-br0"));
    }

    #[test]
    fn an_omitted_launcher_defaults_for_the_node() {
        let pool: PoolConfig<UnresolvedLauncher> = serde_json::from_value(example()).unwrap();
        assert_eq!(
            pool.clone().resolve_launcher(true).launcher,
            LauncherKind::Incus
        );
        assert_eq!(
            pool.resolve_launcher(false).launcher,
            LauncherKind::Firecracker
        );

        let mut explicit = example();
        explicit["launcher"] = json!("incus");
        let pool: PoolConfig<UnresolvedLauncher> = serde_json::from_value(explicit).unwrap();
        assert_eq!(pool.resolve_launcher(false).launcher, LauncherKind::Incus);
    }

    #[test]
    fn a_class_larger_than_the_budget_is_refused() {
        let mut value = example();
        value["classes"][0]["cpu"] = json!(32);
        let pool: PoolConfig = serde_json::from_value(value).expect("a pool");
        assert!(pool.check().is_err());
    }

    #[test]
    fn sizes_parse() {
        assert_eq!(parse_mib("512MiB"), Some(512));
        assert_eq!(parse_mib("2GiB"), Some(2048));
        assert_eq!(parse_mib("2GB"), None);
        assert_eq!(parse_mib("GiB"), None);
    }
}
