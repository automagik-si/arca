//! Local OS-update and security readings for a node with no incus-osd.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use crate::native_command;
use crate::osd::{self, OsUpdate, OsdReading, UpdateMemory, UpdateTrust};

const SECURE_BOOT: &str = "firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const TPM: &str = "class/tpm/tpm0";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

/// The host commands and booted release information used by the update reader.
pub trait SysupdateSource: Send + Sync {
    fn installed_versions(&self) -> Option<Value>;
    fn boot_status(&self) -> Option<String>;
    fn booted_version(&self) -> Option<String>;
    /// The update document incus-osd would serve, from an OS with its own update step. It replaces the three reads above.
    fn update_document(&self) -> Option<Value> {
        None
    }
}

/// The systemd tools and os-release of this machine.
pub struct Systemd;

impl SysupdateSource for Systemd {
    fn installed_versions(&self) -> Option<Value> {
        // Debian's systemd installs these tools under /usr/lib/systemd, outside the service PATH.
        let bytes = systemd_output("systemd-sysupdate", &["--offline", "--json=short", "list"])?;
        serde_json::from_slice(&bytes).ok()
    }

    fn boot_status(&self) -> Option<String> {
        String::from_utf8(systemd_output("systemd-bless-boot", &["status"])?).ok()
    }

    fn booted_version(&self) -> Option<String> {
        let release = fs::read_to_string("/etc/os-release")
            .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
            .ok()?;
        release.lines().find_map(|line| {
            let value = line.strip_prefix("IMAGE_VERSION=")?.trim();
            let unquoted = value
                .strip_prefix('"')
                .and_then(|text| text.strip_suffix('"'))
                .or_else(|| {
                    value
                        .strip_prefix('\'')
                        .and_then(|text| text.strip_suffix('\''))
                });
            osd::plain_version(unquoted.unwrap_or(value))
        })
    }
}

fn systemd_output(tool: &str, args: &[&str]) -> Option<Vec<u8>> {
    let program = Path::new("/usr/lib/systemd").join(tool);
    let (code, bytes) = native_command::output(Command::new(program).args(args), COMMAND_TIMEOUT)?;
    (code == 0).then_some(bytes)
}

/// Which of the two security flags in an OsdReading were actually observed. Incus supplies both together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityKnown {
    pub secure_boot: bool,
    pub tpm: bool,
}

impl Default for SecurityKnown {
    fn default() -> Self {
        Self {
            secure_boot: true,
            tpm: true,
        }
    }
}

/// Read systemd and sysfs alongside the optional Arca update metadata. Only native update reads advance this memory.
pub(crate) fn read(
    source: &dyn SysupdateSource,
    sys_root: &Path,
    metadata_path: &Path,
    at: u64,
    memory: &mut UpdateMemory,
    uptime_ms: Option<u64>,
) -> (Option<OsdReading>, OsUpdate, SecurityKnown) {
    let secure_boot = read_secure_boot(sys_root);
    let tpm_ok = read_tpm(sys_root);
    let metadata = fs::read(metadata_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let document = source.update_document().map(|document| {
        memory.observe_document(&document);
        osd::update_state(&document, None, at, memory)
    });
    let update = document.or_else(|| {
        let versions = source.installed_versions()?;
        let booted = source.booted_version();
        let boot_status = source.boot_status();
        from_documents(
            &versions,
            booted.as_deref(),
            boot_status.as_deref(),
            metadata.as_ref(),
            at,
            memory,
        )
    });
    let reading = (secure_boot.is_some() || tpm_ok.is_some() || update.is_some()).then(|| {
        let last_check = update.as_ref().and_then(|state| state.last_check_at);
        let mut reading = memory.reading(
            at,
            secure_boot.unwrap_or_default(),
            tpm_ok.unwrap_or_default(),
            last_check,
            uptime_ms,
        );
        if update.is_none() {
            reading.update_failed = None;
            reading.last_success_ms = None;
        }
        reading
    });
    let security = SecurityKnown {
        secure_boot: secure_boot.is_some(),
        tpm: tpm_ok.is_some(),
    };
    (
        reading,
        update.unwrap_or_else(|| OsUpdate::unknown(at)),
        security,
    )
}

fn read_secure_boot(sys_root: &Path) -> Option<bool> {
    let contents = fs::read(sys_root.join(SECURE_BOOT)).ok()?;
    match contents.as_slice() {
        [_, _, _, _, 0] => Some(false),
        [_, _, _, _, 1] => Some(true),
        _ => None,
    }
}

fn read_tpm(sys_root: &Path) -> Option<bool> {
    let tpm = sys_root.join(TPM);
    let version = fs::read_to_string(tpm.join("tpm_version_major")).ok()?;
    let target = fs::canonicalize(&tpm).ok()?;
    if target
        .ancestors()
        .any(|path| path.ends_with("devices/virtual"))
        || !tpm.join("device").exists()
    {
        return Some(false);
    }
    let software = |name: &str| name.contains("swtpm") || name.contains("tpm_vtpm_proxy");
    let software_tpm = software(&target.to_string_lossy())
        || fs::read_link(&tpm).is_ok_and(|target| software(&target.to_string_lossy()))
        || ["device", "device/driver", "device/driver/module"]
            .iter()
            .any(|path| {
                fs::read_link(tpm.join(path))
                    .is_ok_and(|target| software(&target.to_string_lossy()))
            })
        || ["device/description", "device/modalias", "device/uevent"]
            .iter()
            .any(|path| fs::read_to_string(tpm.join(path)).is_ok_and(|text| software(&text)));
    Some(version.trim() == "2" && !software_tpm)
}

/// Map systemd v257's offline list into the shared update state. Its `current` is the newest installed image
/// and `all` is ordered newest first. The booted image's version comes from `IMAGE_VERSION`.
/// The optional local metadata holds the check result and policy. Its `last_check` is an RFC 3339 time
/// or epoch milliseconds, and its `good_version` identifies the last confirmed slot when available.
pub fn from_documents(
    versions: &Value,
    booted: Option<&str>,
    boot_status: Option<&str>,
    metadata: Option<&Value>,
    at: u64,
    memory: &mut UpdateMemory,
) -> Option<OsUpdate> {
    let newest = osd::plain_version(versions.get("current")?.as_str()?)?;
    let installed = versions
        .get("all")?
        .as_array()?
        .iter()
        .map(|entry| osd::plain_version(entry.as_str()?))
        .collect::<Option<Vec<_>>>()?;
    let newest_index = installed.iter().position(|version| version == &newest)?;
    let booted = booted.and_then(osd::plain_version);
    let booted_index = booted
        .as_ref()
        .and_then(|booted| installed.iter().position(|version| version == booted));
    let previous = booted_index
        .and_then(|index| installed.get(index + 1))
        .cloned();

    let boot_status = boot_status.map(str::trim).filter(|status| {
        matches!(
            *status,
            "good" | "clean" | "indeterminate" | "bad" | "dirty"
        )
    });
    let rollback = boot_status == Some("bad");
    let pending = match (rollback, booted_index) {
        (true, _) => previous.clone(),
        (false, Some(index)) if newest_index < index => Some(newest),
        _ => None,
    };
    let metadata = metadata.unwrap_or(&Value::Null);
    let last_check = metadata.get("last_check").and_then(|time| {
        time.as_u64()
            .filter(|ms| *ms > 0)
            .or_else(|| osd::rfc3339_ms(time.as_str()?))
    });
    let result = osd::text_at(metadata, "/last_result");
    if let Some(result) = result.as_deref() {
        memory.observe_status(result, last_check);
    }
    let embedded = osd::fingerprint_at(metadata, "/trust/embedded_ca_fingerprint");
    let presented = osd::fingerprint_at(metadata, "/trust/presented_ca_fingerprint");
    let failures = metadata.pointer("/trust/failures").and_then(Value::as_u64);
    let escalated = metadata
        .pointer("/trust/escalated")
        .and_then(Value::as_bool);
    let mut state = OsUpdate {
        known: true,
        version: booted.clone(),
        channel: osd::text_at(metadata, "/channel"),
        check_frequency: osd::text_at(metadata, "/check_frequency"),
        automatic: metadata.get("automatic").and_then(Value::as_bool),
        last_check_at: last_check,
        needs_reboot: booted_index.map(|_| pending.is_some()),
        pending_version: pending,
        previous_version: previous,
        good_version: if boot_status == Some("good") {
            booted
        } else {
            metadata
                .get("good_version")
                .and_then(Value::as_str)
                .and_then(osd::plain_version)
        },
        last_result: result
            .as_deref()
            .and_then(osd::classify_health_result)
            .or_else(|| boot_status.map(str::to_string)),
        last_reason: osd::text_at(metadata, "/last_reason")
            .as_deref()
            .and_then(osd::classify_health_reason)
            .or_else(|| rollback.then(|| "boot marked bad".to_string())),
        last_error_kind: osd::error_kind_at(metadata, "/last_error_kind"),
        trust: (embedded.is_some()
            || presented.is_some()
            || failures.is_some()
            || escalated.is_some())
        .then_some(UpdateTrust {
            embedded_ca_fingerprint: embedded,
            presented_ca_fingerprint: presented,
            failures,
            escalated,
        }),
        ..OsUpdate::unknown(at)
    };
    memory.populate(&mut state);
    Some(state)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;

    use super::*;
    use crate::osd::{NEVER_CHECKED_MS, STALE_CHECK_MS};

    const AT: u64 = 1_793_527_200_000;

    struct Fixture {
        root: PathBuf,
        boot: Option<&'static str>,
    }

    impl Fixture {
        fn new(boot: Option<&'static str>) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "arca-sysupdate-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self { root, boot }
        }

        fn write(&self, path: &str, contents: impl AsRef<[u8]>) {
            let path = self.root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        fn link(&self, target: &str, path: &str) {
            let path = self.root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            symlink(target, path).unwrap();
        }

        fn hardware_tpm(&self, version: &str) {
            const CHIP: &str = "devices/LNXSYSTM:00/LNXSYBUS:00/MSFT0101:00/tpm/tpm0";
            self.write(&format!("{CHIP}/tpm_version_major"), version);
            self.link("../..", &format!("{CHIP}/device"));
            self.link(&format!("../../{CHIP}"), TPM);
        }

        fn read(
            &self,
            at: u64,
            memory: &mut UpdateMemory,
            uptime: Option<u64>,
        ) -> (Option<OsdReading>, OsUpdate, SecurityKnown) {
            read(
                self,
                &self.root,
                &self.root.join("state.json"),
                at,
                memory,
                uptime,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl SysupdateSource for Fixture {
        fn installed_versions(&self) -> Option<Value> {
            serde_json::from_slice(&fs::read(self.root.join("list.json")).ok()?).ok()
        }

        fn boot_status(&self) -> Option<String> {
            self.boot.map(str::to_string)
        }

        fn booted_version(&self) -> Option<String> {
            Some("202611020000".into())
        }
    }

    #[test]
    fn newer_installed_image_needs_reboot() {
        let host = Fixture::new(Some("good\n"));
        host.write("list.json", br#"{"current":"202611030000","all":["202611030000","202611020000","202611010000"],"appstreamUrls":[]}"#);
        host.write(SECURE_BOOT, [7, 0, 0, 0, 1]);
        host.hardware_tpm("2\n");
        host.write("state.json", json!({
            "channel": "stable", "check_frequency": "6h", "automatic": true, "last_check": AT,
            "last_result": "OS has been updated to version 202611030000",
            "last_reason": "update installed", "last_error_kind": "raw error must stay local",
            "last_error": "raw error must stay local",
            "trust": {"embedded_ca_fingerprint": "AA:BB", "presented_ca_fingerprint": "raw error",
                      "failures": 2, "escalated": false},
        }).to_string());
        let (reading, state, security) = host.read(AT, &mut UpdateMemory::default(), None);
        assert_eq!(state.needs_reboot, Some(true));
        assert_eq!(state.pending_version.as_deref(), Some("202611030000"));
        assert_eq!(state.version.as_deref(), Some("202611020000"));
        assert_eq!(state.good_version, state.version);
        assert_eq!(state.previous_version.as_deref(), Some("202611010000"));
        assert_eq!(state.last_success_at, Some(AT));
        assert_eq!(state.last_updated_at, Some(AT));
        assert_eq!(state.last_updated_version, state.pending_version);
        assert_eq!(state.last_error_kind, None);
        let reading = reading.unwrap();
        assert_eq!(reading.update_failed, Some(false));
        assert!(reading.secure_boot && reading.tpm_ok);
        assert_eq!(security, SecurityKnown::default());
        assert!(!serde_json::to_string(&state).unwrap().contains("raw error"));
    }

    #[test]
    fn a_bad_boot_returns_to_the_previous_slot() {
        let host = Fixture::new(Some("bad"));
        host.write(
            "list.json",
            br#"{"current":"202611020000","all":["202611020000","202611010000"]}"#,
        );
        host.write("state.json", br#"{"good_version":"202611010000"}"#);
        let (_, state, _) = host.read(AT, &mut UpdateMemory::default(), None);
        assert_eq!(state.needs_reboot, Some(true));
        assert_eq!(state.pending_version, state.previous_version);
        assert_eq!(state.good_version, state.previous_version);
        assert_eq!(state.last_result.as_deref(), Some("bad"));
        assert_eq!(state.last_reason.as_deref(), Some("boot marked bad"));

        for status in ["good", "indeterminate", "dirty", "clean"] {
            let state = from_documents(
                &host.installed_versions().unwrap(),
                Some("202611020000"),
                Some(status),
                None,
                AT,
                &mut UpdateMemory::default(),
            )
            .unwrap();
            assert_eq!(state.needs_reboot, Some(false), "{status}");
            assert_eq!(state.pending_version, None);
            assert_eq!(state.good_version.is_some(), status == "good");
            assert_eq!(state.last_result.as_deref(), Some(status));
        }
    }

    #[test]
    fn failures_and_stale_checks_carry_the_last_success_time() {
        let host = Fixture::new(None);
        host.write(
            "list.json",
            br#"{"current":"202611020000","all":["202611020000"]}"#,
        );
        let memory = &mut UpdateMemory::default();
        assert_eq!(
            host.read(AT, memory, Some(NEVER_CHECKED_MS - 1))
                .0
                .unwrap()
                .update_failed,
            None
        );
        assert_eq!(
            host.read(AT, memory, Some(NEVER_CHECKED_MS))
                .0
                .unwrap()
                .update_failed,
            Some(true)
        );

        host.write(
            "state.json",
            json!({"last_check": AT, "last_result": "success"}).to_string(),
        );
        assert_eq!(
            host.read(AT, memory, None).0.unwrap().update_failed,
            Some(false)
        );
        host.write(
            "state.json",
            json!({"last_check": AT + 1, "last_result": "Checking for OS updates"}).to_string(),
        );
        let stale = host.read(AT + STALE_CHECK_MS, memory, None).0.unwrap();
        assert_eq!(stale.update_failed, Some(true));
        assert_eq!(stale.last_success_ms, Some(AT));

        host.write(
            "state.json",
            json!({"last_check": AT + 1, "last_result": "failed", "last_error_kind": "signature"})
                .to_string(),
        );
        let (reading, state, _) = host.read(AT + 2, memory, None);
        assert_eq!(reading.unwrap().update_failed, Some(true));
        assert_eq!(state.last_check_at, Some(AT + 1));
        assert_eq!(state.last_success_at, Some(AT));
        assert_eq!(state.last_error_kind.as_deref(), Some("signature"));
    }

    #[test]
    fn sysupdate_redacts_runtime_identifiers_in_health_fields() {
        let host = Fixture::new(Some("indeterminate"));
        host.write(
            "list.json",
            br#"{"current":"202611020000","all":["202611020000","202611010000"]}"#,
        );
        host.write(
            "state.json",
            json!({
                "good_version": "202611010000 on 192.0.2.55",
                "last_result": "Needs you: instance secret-proj/secret-vm is not running on 192.0.2.55",
                "last_reason": "3 health checks failed, last: address 192.0.2.55 is missing",
            })
            .to_string(),
        );
        let (_, state, _) = host.read(AT, &mut UpdateMemory::default(), None);
        assert_eq!(state.good_version, None);
        assert_eq!(state.last_result.as_deref(), Some("needs_owner"));
        assert_eq!(state.last_reason.as_deref(), Some("network"));
        let serialized = serde_json::to_string(&state).unwrap();
        assert!(!serialized.contains("192.0.2.55"));
        assert!(!serialized.contains("secret-proj/secret-vm"));

        // Canary booted version is also rejected by plain_version().
        let canary_state = from_documents(
            &host.installed_versions().unwrap(),
            Some("192.0.2.55 secret-proj/secret-vm"),
            Some("indeterminate"),
            None,
            AT,
            &mut UpdateMemory::default(),
        )
        .unwrap();
        assert_eq!(canary_state.version, None);
        let canary_json = serde_json::to_string(&canary_state).unwrap();
        assert!(!canary_json.contains("192.0.2.55"));
        assert!(!canary_json.contains("secret-proj/secret-vm"));
    }

    #[test]
    fn security_observations_are_independent_and_an_unknown_host_has_no_reading() {
        let host = Fixture::new(None);
        let memory = &mut UpdateMemory::default();
        let (reading, state, _) = host.read(AT, memory, Some(NEVER_CHECKED_MS));
        assert_eq!(state, OsUpdate::unknown(AT));
        assert_eq!(reading, None);
        host.write("list.json", br#"{"current":null,"all":[]}"#);
        host.write(SECURE_BOOT, [7, 0, 0, 0]);
        assert_eq!(host.read(AT, memory, None).0, None);
        host.write(SECURE_BOOT, [7, 0, 0, 0, 0]);
        let (reading, state, security) = host.read(AT, memory, Some(NEVER_CHECKED_MS));
        let reading = reading.unwrap();
        assert_eq!(state, OsUpdate::unknown(AT));
        assert!(!reading.secure_boot);
        assert_eq!(reading.update_failed, None);
        assert_eq!(
            security,
            SecurityKnown {
                secure_boot: true,
                tpm: false
            }
        );

        host.hardware_tpm("1\n");
        assert_eq!(read_tpm(&host.root), Some(false));
        host.write(&format!("{TPM}/tpm_version_major"), "2\n");
        assert_eq!(read_tpm(&host.root), Some(true));
        host.write(&format!("{TPM}/device/description"), "swtpm");
        assert_eq!(read_tpm(&host.root), Some(false));
        fs::remove_file(host.root.join(SECURE_BOOT)).unwrap();
        assert!(!host.read(AT, memory, None).2.secure_boot);
    }

    #[test]
    fn the_kernel_vtpm_proxy_is_not_a_hardware_tpm() {
        let host = Fixture::new(None);
        assert_eq!(read_tpm(&host.root), None);
        host.write("devices/virtual/tpm/tpm0/tpm_version_major", "2\n");
        host.link("../../devices/virtual/tpm/tpm0", TPM);
        assert_eq!(read_tpm(&host.root), Some(false));

        host.link("..", "devices/virtual/tpm/tpm0/device");
        assert_eq!(read_tpm(&host.root), Some(false));
    }

    #[test]
    fn a_hardware_tpm2_has_a_backing_device() {
        let host = Fixture::new(None);
        host.hardware_tpm("2\n");
        assert_eq!(read_tpm(&host.root), Some(true));

        fs::remove_file(host.root.join(TPM).join("device")).unwrap();
        assert_eq!(read_tpm(&host.root), Some(false));
    }
}
