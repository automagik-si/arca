//! SMART health from incus-osd or local smartctl. A drive with SMART disabled or unsupported has unknown health.
//!
//! incus-osd names a drive by its `/dev/disk/by-id/` link, and that link holds the model and the serial number. So a drive's
//! reading carries a label made from a hash of that name, never the name itself. The model, the serial, the WWN and every other
//! field are dropped when the body is read, so none of them reaches a reading, a label, an error or a log.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use arca_incus::{IncusError, IncusRead};
use rustix::fs::{Dev, major, minor};
use serde_json::Value;

use crate::native_command;

/// The storage document: the drive list under `state.drives`, each with its SMART state.
pub const STORAGE_PATH: &str = "/os/1.0/system/storage";

/// The prefix of every drive label.
const LABEL_PREFIX: &str = "drive-";

/// One listed drive, as the label the export and the alerts carry, and whether its SMART health check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveReading {
    /// `drive-` and twelve hex digits: a hash of the by-id path. It is stable across reads and carries no part of the ID.
    pub device: String,
    /// Whether the SMART health check passed. `None` when the drive has no usable SMART result.
    pub passed: Option<bool>,
}

/// The SMART state of the listed drives, read at `at`. A listed drive with an ID has an entry, with `passed` unknown when it has
/// no usable SMART result. A drive with no ID and no usable SMART result has no entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrivesReading {
    /// Epoch milliseconds when the read ran.
    pub at: u64,
    /// The drives, in the order incus-osd lists them.
    pub drives: Vec<DriveReading>,
}

/// Reads the storage document at `at`. `None` when the GET fails, as a plain Incus answers 404, so an unlike host is unknown.
pub(crate) fn read<R: IncusRead>(incus: &R, at: u64) -> Result<Option<DrivesReading>, IncusError> {
    Ok(from_document(&incus.get(STORAGE_PATH)?, at))
}

/// Parse one smartctl health and identity report. Bits 0 through 2 are command, open and data errors.
/// Bits 3 and 4 describe current failure; the remaining bits describe historical failures.
pub fn from_smartctl_json(drive_id: &str, document: &Value) -> Option<DriveReading> {
    let status = smartctl_exit(document)?;
    if drive_id.is_empty() {
        return None;
    }
    let verdict = document
        .pointer("/smart_status/passed")
        .and_then(Value::as_bool);
    // ATA can report a failing verdict from its attributes even when the health command fails.
    if verdict == Some(false) {
        return Some(DriveReading {
            device: device_label(drive_id),
            passed: verdict,
        });
    }
    let enabled = document.pointer("/smart_support/enabled");
    let available = document.pointer("/smart_support/available");
    // ATA smartctl sets bit 2 when -H cannot run because the drive explicitly lacks SMART.
    let unsupported = matches!(enabled, None | Some(Value::Bool(false)))
        && available == Some(&Value::Bool(false));
    let command_errors = status & 0b111;
    if (command_errors != 0 && !(unsupported && command_errors == 4)) || status & 0b1_1000 != 0 {
        return None;
    }
    let passed = match (enabled, available) {
        (Some(Value::Bool(false)), _) | (None, Some(Value::Bool(false))) => None,
        (Some(Value::Bool(true)), None | Some(Value::Bool(true))) => Some(verdict?),
        _ => return None,
    };
    Some(DriveReading {
        device: device_label(drive_id),
        passed,
    })
}

/// A failed read makes the entire batch unknown. Only the hashed IDs and health flags leave the parser.
pub fn from_smartctl_reports(entries: &[(&str, &Value)], at: u64) -> Option<DrivesReading> {
    let drives = entries
        .iter()
        .map(|(id, report)| from_smartctl_json(id, report))
        .collect::<Option<Vec<_>>>()?;
    Some(DrivesReading { at, drives })
}

fn smartctl_exit(document: &Value) -> Option<u8> {
    document
        .pointer("/smartctl/exit_status")?
        .as_u64()?
        .try_into()
        .ok()
}

pub(crate) fn read_host(by_id: &Path, sys_root: &Path, at: u64) -> Option<DrivesReading> {
    scan_host(
        by_id,
        sys_root,
        at,
        block_device_number,
        native_command::output,
    )
}

fn block_device_number(path: &Path) -> io::Result<Option<Dev>> {
    let metadata = fs::metadata(path)?;
    Ok(metadata
        .file_type()
        .is_block_device()
        .then(|| metadata.rdev()))
}

fn scan_host(
    by_id: &Path,
    sys_root: &Path,
    at: u64,
    device_number: impl Fn(&Path) -> io::Result<Option<Dev>>,
    mut output: impl FnMut(&mut Command, Duration) -> Option<(i32, Vec<u8>)>,
) -> Option<DrivesReading> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut devices = BTreeMap::new();
    let sys_block = sys_root.join("dev/block");
    for entry in fs::read_dir(by_id).ok()? {
        if Instant::now() >= deadline {
            return None;
        }
        let entry = entry.ok()?;
        if !entry.file_type().ok()?.is_symlink() {
            continue;
        }
        let alias = entry.path();
        let node = fs::canonicalize(&alias).ok()?;
        let Some(number) = device_number(&node).ok()? else {
            continue;
        };
        let device = sys_block.join(format!("{}:{}", major(number), minor(number)));
        if device.join("partition").exists()
            || device.join("dm").is_dir()
            || device.join("md").is_dir()
            || device.join("loop").is_dir()
            || !device.join("device").is_symlink()
            || fs::read_to_string(device.join("removable")).is_ok_and(|value| value.trim() == "1")
            || node.file_name()?.as_encoded_bytes().starts_with(b"sr")
        {
            continue;
        }
        // udev may supply several aliases. The first in lexical order determines the label.
        let selected = devices
            .entry(number)
            .or_insert_with(|| (alias.clone(), node.clone()));
        if alias < selected.0 {
            *selected = (alias, node);
        }
    }
    let mut drives = Vec::with_capacity(devices.len());
    for (alias, node) in devices.into_values() {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let (code, bytes) = output(
            Command::new("smartctl").args(["-H", "-i", "-j"]).arg(node),
            remaining.min(Duration::from_secs(2)),
        )?;
        let report: Value = serde_json::from_slice(&bytes).ok()?;
        if i32::from(smartctl_exit(&report)?) != code {
            return None;
        }
        drives.push(from_smartctl_json(alias.to_str()?, &report)?);
    }
    Some(DrivesReading { at, drives })
}

/// The reading the storage document gives at `at`. A drive with SMART enabled needs an ID and a boolean `passed`; when one is
/// missing or the wrong type the whole reading is `None`, so a failing drive is never hidden as absent. A SMART block with a
/// non-empty `error` (incus-osd could not read the drive's SMART data) makes the whole reading `None` too. A listed drive with an
/// ID whose SMART block is missing, null or disabled has `passed: None`, so its alert is held as unknown until the drive leaves
/// the listing. A drive with no ID and no usable SMART block is skipped. A document without a drive list is `None`.
pub fn from_document(document: &Value, at: u64) -> Option<DrivesReading> {
    let drives = document.pointer("/state/drives")?.as_array()?;
    let mut readings = Vec::new();
    for drive in drives {
        let Some(smart) = drive.get("smart").filter(|smart| !smart.is_null()) else {
            readings.extend(without_result(drive));
            continue;
        };
        if !error_is_empty(smart)? {
            return None;
        }
        if !smart.get("enabled")?.as_bool()? {
            readings.extend(without_result(drive));
            continue;
        }
        let id = drive.get("id")?.as_str()?;
        let passed = smart.get("passed")?.as_bool()?;
        readings.push(DriveReading {
            device: device_label(id),
            passed: Some(passed),
        });
    }
    Some(DrivesReading {
        at,
        drives: readings,
    })
}

/// The reading of a listed drive that has no usable SMART result: `passed` unknown when the drive has an ID, else no reading.
fn without_result(drive: &Value) -> Option<DriveReading> {
    let id = drive.get("id")?.as_str()?;
    Some(DriveReading {
        device: device_label(id),
        passed: None,
    })
}

/// Whether a SMART block's `error` is empty. An absent or null `error` is empty; a string is empty when it has no text; any
/// other type is `None`, so the reading is unknown.
fn error_is_empty(smart: &Value) -> Option<bool> {
    match smart.get("error") {
        None | Some(Value::Null) => Some(true),
        Some(Value::String(text)) => Some(text.is_empty()),
        Some(_) => None,
    }
}

/// The label of a drive, from its incus-osd ID: `drive-` and the low 48 bits of the 64-bit FNV-1a hash of the ID, in hex. The
/// hash is fixed by its constants, so a label is the same on every read and across restarts.
pub fn device_label(id: &str) -> String {
    format!(
        "{LABEL_PREFIX}{:012x}",
        fnv1a(id.as_bytes()) & 0xffff_ffff_ffff
    )
}

/// The 64-bit FNV-1a hash of `bytes`.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustix::fs::makedev;
    use serde_json::json;

    use super::*;

    struct ScanFixture(PathBuf);

    impl ScanFixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "arca-smart-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }
    }

    impl Drop for ScanFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn native_smart_scans_only_whole_fixed_hardware_disks() {
        let fixture = ScanFixture::new();
        let dev = fixture.0.join("dev");
        let by_id = dev.join("disk/by-id");
        let sys = fixture.0.join("sys");
        fs::create_dir_all(&by_id).unwrap();
        fs::create_dir_all(sys.join("dev/block")).unwrap();
        fs::create_dir_all(sys.join("devices/block")).unwrap();

        let disks = [
            ("nvme0n1", "nvme-FAKE_SERIAL", 259, 0, None),
            ("dm-0", "dm-name-crypt", 253, 0, Some("dm")),
            ("md0", "md-name-raid", 9, 0, Some("md")),
            ("nvme0n1p1", "lvm-pv-uuid-FAKE", 259, 1, Some("partition")),
            ("sda", "usb-FAKE_SERIAL", 8, 0, Some("removable")),
            ("sr0", "scsi-FAKE_OPTICAL", 11, 0, None),
            ("loop0", "loop-FAKE", 7, 0, Some("loop")),
            ("zram0", "zram-FAKE", 252, 0, Some("no-device")),
        ];
        for (name, alias, major, minor, exclusion) in disks {
            fs::write(dev.join(name), []).unwrap();
            symlink(Path::new("../..").join(name), by_id.join(alias)).unwrap();
            let device = sys.join("devices/block").join(name);
            fs::create_dir(&device).unwrap();
            symlink(
                Path::new("../../devices/block").join(name),
                sys.join("dev/block").join(format!("{major}:{minor}")),
            )
            .unwrap();
            // Give dm, md and loop a device link in the fixture to exercise their own exclusions.
            if exclusion != Some("no-device") {
                symlink("..", device.join("device")).unwrap();
            }
            fs::write(
                device.join("removable"),
                if exclusion == Some("removable") {
                    "1\n"
                } else {
                    "0\n"
                },
            )
            .unwrap();
            match exclusion {
                Some("partition") => fs::write(device.join("partition"), "1\n").unwrap(),
                Some(kind @ ("dm" | "md" | "loop")) => fs::create_dir(device.join(kind)).unwrap(),
                _ => {}
            }
        }
        // Create the smaller alias after the larger one so the expected label never depends on insertion order.
        let smallest_alias = by_id.join("nvme-FAKE_EUI");
        symlink("../../nvme0n1", &smallest_alias).unwrap();

        let nvme = dev.join("nvme0n1").into_os_string();
        let mut calls = Vec::new();
        let reading = scan_host(
            &by_id,
            &sys,
            42,
            |node| {
                Ok(disks.iter().find_map(|&(name, _, major, minor, _)| {
                    (node.file_name() == Some(OsStr::new(name))).then(|| makedev(major, minor))
                }))
            },
            |cmd, _| {
                assert_eq!(cmd.get_program(), "smartctl");
                let args = cmd.get_args().map(OsStr::to_os_string).collect::<Vec<_>>();
                let is_nvme = args.last() == Some(&nvme);
                calls.push(args);
                if !is_nvme {
                    return Some((1, br#"{"smartctl":{"exit_status":1}}"#.to_vec()));
                }
                Some((0, br#"{"smartctl":{"exit_status":0},"smart_support":{"enabled":true},"smart_status":{"passed":true}}"#.to_vec()))
            },
        );
        assert_eq!(calls, [vec!["-H".into(), "-i".into(), "-j".into(), nvme]]);
        assert_eq!(
            reading,
            Some(DrivesReading {
                at: 42,
                drives: vec![DriveReading {
                    device: device_label(smallest_alias.to_str().unwrap()),
                    passed: Some(true),
                }],
            })
        );
    }

    #[test]
    fn smartctl_exit_28_preserves_a_failing_ata_verdict() {
        let mut report = json!({
            "smartctl": {"exit_status": 28},
            "smart_support": {"available": true, "enabled": true},
            "smart_status": {"passed": false},
        });
        assert_eq!(
            from_smartctl_json("disk", &report),
            Some(DriveReading {
                device: device_label("disk"),
                passed: Some(false),
            })
        );

        report["smartctl"]["exit_status"] = json!(4);
        report["smart_status"]["passed"] = json!(true);
        assert_eq!(from_smartctl_json("disk", &report), None);
        report.as_object_mut().unwrap().remove("smart_status");
        assert_eq!(from_smartctl_json("disk", &report), None);
    }

    #[test]
    fn smartctl_reports_nvme_health_and_a_failing_sata_drive_without_identifiers() {
        let nvme_id = "/dev/disk/by-id/nvme-FAKE_NVME_SERIAL";
        let sata_id = "/dev/disk/by-id/ata-FAKE_SATA_SERIAL";
        let nvme = json!({
            "device": {"name": "/dev/nvme0n1", "protocol": "NVMe"},
            "model_name": "FAKE NVMe MODEL", "serial_number": "FAKE_NVME_SERIAL",
            "wwn": {"naa": 5, "id": 12345678},
            "smart_support": {"available": true, "enabled": true},
            "smart_status": {"passed": true}, "smartctl": {"exit_status": 0},
        });
        let sata = json!({
            "device": {"name": "/dev/sda", "protocol": "ATA"},
            "model_name": "FAKE SATA MODEL", "serial_number": "FAKE_SATA_SERIAL",
            "wwn": {"naa": 5, "id": 23456789},
            "smart_support": {"available": true, "enabled": true},
            "smart_status": {"passed": false}, "smartctl": {"exit_status": 8},
        });
        let reading = from_smartctl_reports(&[(nvme_id, &nvme), (sata_id, &sata)], 42).unwrap();
        assert_eq!(reading.at, 42);
        assert_eq!(reading.drives[0].device, device_label(nvme_id));
        assert_eq!(reading.drives[0].passed, Some(true));
        assert_eq!(reading.drives[1].device, device_label(sata_id));
        assert_eq!(reading.drives[1].passed, Some(false));
        let rendered = format!("{reading:?}");
        for value in [
            "FAKE", "MODEL", "SERIAL", "/dev/", "wwn", "12345678", "23456789",
        ] {
            assert!(!rendered.contains(value));
        }
    }

    #[test]
    fn smartctl_explicitly_disabled_or_unsupported_drives_have_unknown_health() {
        for (support, exit_status) in [
            (json!({"enabled": false}), 0),
            (json!({"available": false}), 0),
            (json!({"available": false}), 4),
        ] {
            let report =
                json!({"smart_support": support, "smartctl": {"exit_status": exit_status}});
            assert_eq!(from_smartctl_json("disk", &report).unwrap().passed, None);
        }
    }

    #[test]
    fn a_smartctl_error_or_malformed_report_disqualifies_the_batch() {
        let good = json!({
            "smart_support": {"enabled": true}, "smart_status": {"passed": true},
            "smartctl": {"exit_status": 0},
        });
        let mut reports = vec![
            json!({}),
            json!({
                "smart_support": {"enabled": true},
                "smartctl": {"exit_status": 0},
            }),
        ];
        for status in [1, 2, 4, 8, 16, 256] {
            let mut report = good.clone();
            report["smartctl"]["exit_status"] = json!(status);
            reports.push(report);
        }
        let mut wrong_type = good.clone();
        wrong_type["smart_status"]["passed"] = json!("true");
        reports.push(wrong_type);
        for report in reports {
            assert_eq!(
                from_smartctl_reports(&[("ok", &good), ("error", &report)], 4),
                None
            );
        }
        let mut historic = good;
        historic["smartctl"]["exit_status"] = json!(0b1110_0000);
        assert_eq!(
            from_smartctl_json("disk", &historic).unwrap().passed,
            Some(true)
        );
    }

    #[test]
    fn a_label_is_stable_has_twelve_hex_digits_and_carries_no_part_of_the_id() {
        let id = "/dev/disk/by-id/ata-FAKE-MODEL-NOT-REAL_FAKE-SERIAL-0001";
        let label = device_label(id);
        assert_eq!(label, device_label(id), "the same ID gives the same label");
        let digits = label.strip_prefix(LABEL_PREFIX).expect("the drive prefix");
        assert_eq!(digits.len(), 12);
        assert!(digits.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!label.contains("FAKE") && !label.contains("disk"));
        assert_ne!(
            label,
            device_label("/dev/disk/by-id/ata-FAKE-MODEL-NOT-REAL_FAKE-SERIAL-0002")
        );
    }

    #[test]
    fn a_listed_drive_without_a_usable_smart_result_reads_as_unknown() {
        let document = json!({ "state": { "drives": [
            { "id": "disk1", "smart": { "enabled": false, "passed": false } },
            { "id": "disk2" },
            { "id": "disk3", "smart": null },
        ] } });
        assert_eq!(
            from_document(&document, 7),
            Some(DrivesReading {
                at: 7,
                drives: vec![
                    DriveReading {
                        device: device_label("disk1"),
                        passed: None,
                    },
                    DriveReading {
                        device: device_label("disk2"),
                        passed: None,
                    },
                    DriveReading {
                        device: device_label("disk3"),
                        passed: None,
                    },
                ]
            })
        );
    }

    #[test]
    fn a_drive_without_an_id_and_without_a_smart_result_is_skipped() {
        let document = json!({ "state": { "drives": [
            { "smart": { "enabled": false, "passed": false } },
            { "smart": null },
            { },
        ] } });
        assert_eq!(
            from_document(&document, 7),
            Some(DrivesReading {
                at: 7,
                drives: Vec::new()
            })
        );
    }

    #[test]
    fn an_enabled_drive_missing_its_id_or_its_result_makes_the_reading_unknown() {
        for drive in [
            json!({ "smart": { "enabled": true, "passed": true } }),
            json!({ "id": "disk1", "smart": { "enabled": true } }),
            json!({ "id": "disk1", "smart": { "enabled": true, "passed": "yes" } }),
        ] {
            let document = json!({ "state": { "drives": [drive] } });
            assert_eq!(from_document(&document, 1), None);
        }
    }

    #[test]
    fn a_known_id_has_its_pinned_label() {
        // The FNV-1a hash of each ID, computed outside this code: a change to the constants or the mask fails here.
        assert_eq!(
            device_label("/dev/disk/by-id/ata-FAKE-MODEL-NOT-REAL_FAKE-SERIAL-0001"),
            "drive-2743af5e20a8"
        );
        assert_eq!(
            device_label("/dev/disk/by-id/ata-FAKE-MODEL-NOT-REAL_FAKE-SERIAL-0002"),
            "drive-2a43af5e25c1"
        );
        assert_eq!(device_label("disk1"), "drive-5d99c8e8b18f");
    }

    #[test]
    fn a_non_empty_smart_error_makes_the_whole_reading_unknown() {
        for smart in [
            json!({ "enabled": true, "passed": true, "error": "Bad SMART data from drive: parse" }),
            json!({ "enabled": true, "passed": false, "error": "x" }),
            json!({ "enabled": false, "passed": true, "error": "x" }),
            json!({ "enabled": true, "passed": true, "error": 7 }),
        ] {
            let document = json!({ "state": { "drives": [
                { "id": "disk2", "smart": { "enabled": true, "passed": true, "error": "" } },
                { "id": "disk1", "smart": smart },
            ] } });
            assert_eq!(from_document(&document, 1), None, "{document}");
        }
    }

    #[test]
    fn an_empty_or_absent_smart_error_reads_as_before() {
        let document = json!({ "state": { "drives": [
            { "id": "disk1", "smart": { "enabled": true, "passed": true, "error": "" } },
            { "id": "disk2", "smart": { "enabled": true, "passed": false } },
        ] } });
        let read = from_document(&document, 1).expect("both drives read");
        let passed: Vec<Option<bool>> = read.drives.iter().map(|drive| drive.passed).collect();
        assert_eq!(passed, vec![Some(true), Some(false)]);
    }

    #[test]
    fn a_document_without_a_drive_list_is_unknown() {
        assert_eq!(from_document(&json!({ "state": {} }), 1), None);
        assert_eq!(from_document(&json!({}), 1), None);
    }
}
