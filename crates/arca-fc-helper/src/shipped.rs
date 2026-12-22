//! The files a guest is given from the image folder as its kernel, its root file or its scratch disk's template.
//!
//! The same folder holds the app images, which the launcher itself stores there ([`crate::workload::publish`]), so a
//! file's being there does not say who made it. These are only the ones the host's owner put there.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::{Settings, WorkloadImage, only_roots};

/// Whether `name` is one that an app image is stored under. The helper stores what it is sent under no other name.
pub(crate) fn is_app_image(name: &str) -> bool {
    WorkloadImage::parse(name).is_ok()
}

/// The path of the shipped file `name`. A link counts as the file it leads to. The file must be root's (or the helper's
/// own user's), as must every folder above it, and nobody else may write any of them.
pub(crate) fn shipped(settings: &Settings, name: &str) -> Result<PathBuf, String> {
    shipped_to(settings, name, rustix::process::geteuid().as_raw())
}

fn shipped_to(settings: &Settings, name: &str, me: u32) -> Result<PathBuf, String> {
    let named = settings.images.join(name);
    let why = |error| format!("{}: {error}", named.display());
    let path = fs::canonicalize(&named).map_err(why)?;
    let meta = fs::metadata(&path).map_err(why)?;
    let file = path.file_name().unwrap_or_default().to_string_lossy();
    if is_app_image(&file) {
        return Err(format!("{} is an app image", path.display()));
    }
    if !meta.is_file() || (meta.uid() != 0 && meta.uid() != me) || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be root's (or the helper's user's) file that nobody else may write",
            path.display()
        ));
    }
    only_roots(path.parent().unwrap_or(Path::new("/")), me)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_of_another_user_is_not_shipped() {
        let images = std::env::temp_dir().join(format!("arca-fc-shipped-{}", std::process::id()));
        fs::create_dir(&images).unwrap();
        let _cleanup = std::mem::DropGuard::new(images.clone(), |dir| {
            fs::remove_dir_all(dir).unwrap();
        });
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "store": images, "images": images, "jails": images, "firecracker": "firecracker",
            "jailer": "jailer", "uidBase": 200000, "gid": 200000
        }))
        .unwrap();
        let kernel = images.join("vmlinux");
        fs::write(&kernel, "kernel").unwrap();
        let owner = fs::metadata(&kernel).unwrap().uid();
        assert_ne!(owner, 0, "the helper's tests never run as root");
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&images, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(shipped_to(&settings, "vmlinux", owner).is_ok());
        // For a helper that runs as root, or as anyone else, this user's file is not one of its own.
        for me in [0, owner + 1] {
            let why = shipped_to(&settings, "vmlinux", me).unwrap_err();
            assert!(why.contains("vmlinux must be root's"), "{why}");
        }
    }
}
