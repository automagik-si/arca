use arca_import_normalize::{Identity, Image, NETWORK, normalize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

struct Guest {
    files: BTreeMap<String, Vec<u8>>,
    units: BTreeSet<String>,
    masks: BTreeSet<String>,
    resolved: bool,
    dirty: bool,
}
impl Guest {
    fn fixture(os: &str) -> Self {
        let units = match os {
            "Ubuntu 26.04" => vec!["cloud-init-local.service", "walinuxagent.service"],
            "Debian 13" => vec!["one-context.service", "google-guest-agent.service"],
            _ => unreachable!(),
        };
        Self{files:[("/etc/os-release",os),("/etc/fstab","# token fixture stays private\nUUID=root / ext4 defaults 0 1\nLABEL=BOOT /boot ext4 defaults 0 0\nLABEL=UEFI /boot/efi vfat defaults 0 0\n/dev/sdb none swap sw 0 0\nUUID=missing /mnt ext4 nofail 0 0\n"),("/var/lib/tailscale/tailscaled.state","fixture-private-identity")].into_iter().map(|(p,s)|(p.into(),s.as_bytes().into())).collect(),
        units:units.into_iter().chain(["example-first-boot.service","tailscaled.service"]).map(str::to_owned).collect(),masks:BTreeSet::new(),resolved:false,dirty:true}
    }
}
impl Image for Guest {
    fn resolved(&self) -> io::Result<bool> {
        Ok(self.resolved)
    }
    fn resolve(&mut self) -> io::Result<()> {
        self.resolved = true;
        Ok(())
    }
    fn dirty(&self) -> io::Result<bool> {
        assert!(self.resolved);
        Ok(self.dirty)
    }
    fn check_ext4(&self) -> io::Result<()> {
        assert!(!self.dirty);
        Ok(())
    }
    fn repair(&mut self) -> io::Result<()> {
        self.dirty = false;
        Ok(())
    }
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> {
        assert!(!self.dirty);
        Ok(self.files.get(p).cloned())
    }
    fn write(&mut self, p: &str, b: &[u8]) -> io::Result<()> {
        self.files.insert(p.into(), b.into());
        Ok(())
    }
    fn network_enabled(&self) -> io::Result<bool> {
        Ok(true)
    }
    fn enable_network(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn units(&self) -> io::Result<BTreeSet<String>> {
        Ok(self.units.clone())
    }
    fn masked(&self, u: &str) -> io::Result<bool> {
        Ok(self.masks.contains(u))
    }
    fn mask(&mut self, u: &str) -> io::Result<()> {
        self.masks.insert(u.into());
        Ok(())
    }
    fn runtime(&self) -> io::Result<()> {
        assert_eq!(
            &self.files["/etc/systemd/network/05-arca-fc.network"],
            NETWORK.as_bytes()
        );
        Ok(())
    }
}
#[test]
fn both_distributions_replay_and_validate_all_passes_without_exposing_identity() {
    for os in ["Ubuntu 26.04", "Debian 13"] {
        for mode in [Identity::Rehearsal, Identity::FencedCutover] {
            let mut guest = Guest::fixture(os);
            let rows = normalize(&mut guest, mode).unwrap();
            assert_eq!(rows.len(), 7);
            assert!(rows.iter().all(|r| r.validated));
            assert!(
                rows.iter()
                    .any(|r| r.pass == "filesystem.ext4" && r.changed)
            );
            let diff = serde_json::to_string(&rows).unwrap();
            assert!(!diff.contains("private"));
            assert!(!diff.contains("token"));
            let fstab = String::from_utf8(guest.files["/etc/fstab"].clone()).unwrap();
            assert!(fstab.contains("/dev/vda / ext4"));
            assert!(!fstab.contains("LABEL="));
            assert!(!fstab.contains("swap"));
            assert!(fstab.contains("nofail"));
            assert!(guest.masks.contains("example-first-boot.service"));
            assert_eq!(
                guest.masks.contains("tailscaled.service"),
                mode == Identity::Rehearsal
            );
            assert_eq!(
                guest.files["/var/lib/tailscale/tailscaled.state"],
                b"fixture-private-identity"
            );
            assert!(
                normalize(&mut guest, mode)
                    .unwrap()
                    .iter()
                    .all(|r| !r.changed && r.validated)
            );
        }
    }
}
#[test]
fn required_missing_secondary_disk_refuses_activation() {
    let mut guest = Guest::fixture("Debian 13");
    guest
        .files
        .get_mut("/etc/fstab")
        .unwrap()
        .extend_from_slice(b"UUID=missing /srv ext4 defaults 0 2\n");
    assert!(normalize(&mut guest, Identity::Rehearsal).is_err());
}

#[test]
fn file_level_root_conversion_preserves_portable_options_and_required_data_mounts() {
    let mut guest = Guest::fixture("Debian 13");
    guest.files.insert(
        "/etc/fstab".into(),
        b"UUID=source / xfs defaults,noatime 0 0\n".to_vec(),
    );
    normalize(&mut guest, Identity::FencedCutover).unwrap();
    assert_eq!(
        guest.files["/etc/fstab"],
        b"/dev/vda / ext4 defaults,noatime 0 1\n"
    );
    guest
        .files
        .get_mut("/etc/fstab")
        .unwrap()
        .extend_from_slice(b"LABEL=BOOT /srv ext4 defaults 0 2\n");
    assert!(normalize(&mut guest, Identity::FencedCutover).is_err());
}
