//! The files a guest is given from the image folder as its kernel, its root file or its scratch disk's template.
//!
//! The same folder holds the app images, which the launcher itself stores there ([`crate::workload::publish`]), so a
//! file's being there does not say who made it. These are only the ones the host's owner put there.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::{Settings, WorkloadImage, not_only_roots, only_roots};

/// Whether `name` is one that an app image is stored under. The helper stores what it is sent under no other name.
pub(crate) fn is_app_image(name: &str) -> bool {
    WorkloadImage::parse(name).is_ok()
}

/// The path of the shipped file `name`. A link counts as the file it leads to.
pub(crate) fn shipped(settings: &Settings, name: &str) -> Result<PathBuf, String> {
    let me = rustix::process::geteuid().as_raw();
    let path = follow(&settings.images.join(name), me)?;
    check_file(&path, me)?;
    Ok(path)
}

/// Refuses an app image, and any file that is not root's (or `me`'s) or that anyone else may write.
fn check_file(path: &Path, me: u32) -> Result<(), String> {
    let meta = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if is_app_image(&name) {
        return Err(format!("{} is an app image", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if (meta.uid() != 0 && meta.uid() != me) || meta.mode() & 0o022 != 0 {
        return Err(not_only_roots(path));
    }
    Ok(())
}

/// Where `named` leads, with no link left in it. Every folder passed on the way, a link's own among them, must be root's
/// alone: whoever may write one could lead the name elsewhere.
fn follow(named: &Path, me: u32) -> Result<PathBuf, String> {
    let failed = |error| format!("{}: {error}", named.display());
    // The next step is the last one.
    let steps = |path: &Path| -> Vec<OsString> {
        let steps = path.components().rev();
        steps.map(|step| step.as_os_str().into()).collect()
    };
    let (mut at, mut ahead, mut links) = (PathBuf::from("/"), steps(named), 0);
    while let Some(step) = ahead.pop() {
        if step == "." {
            continue;
        }
        if step == ".." {
            at.pop();
            continue;
        }
        let next = at.join(step);
        let meta = fs::symlink_metadata(&next).map_err(failed)?;
        only_roots(&at, meta.is_dir(), me)?;
        if meta.is_symlink() {
            links += 1;
            if links > 40 {
                return Err(format!("{}: too many links", named.display()));
            }
            ahead.extend(steps(&fs::read_link(&next).map_err(failed)?));
        } else {
            at = next;
        }
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_file_or_folder_of_another_user_is_refused() {
        let folder = std::env::temp_dir().join(format!("arca-fc-shipped-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let _cleanup = std::mem::DropGuard::new(folder.clone(), |folder| {
            fs::remove_dir_all(folder).unwrap();
        });
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
        let kernel = folder.join("vmlinux");
        fs::write(&kernel, "kernel").unwrap();
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o444)).unwrap();
        let owner = fs::metadata(&kernel).unwrap().uid();
        assert_ne!(owner, 0, "the helper's tests never run as root");
        check_file(&kernel, owner).unwrap();
        only_roots(&folder, false, owner).unwrap();
        // To a helper that runs as root, or as anyone else, this user is another one.
        for me in [0, owner + 1] {
            assert_eq!(check_file(&kernel, me), Err(not_only_roots(&kernel)));
            let why = only_roots(&folder, true, me).unwrap_err();
            assert!(why.starts_with(&not_only_roots(&folder)), "{why}");
        }
    }
}
