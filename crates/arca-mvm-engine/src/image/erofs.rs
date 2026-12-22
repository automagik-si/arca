use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use rustix::fs::{FlockOperation, flock};

use super::flatten::{Archive, Limits};
use super::pull::{self, LayerSource, Platform};
use super::{BuiltImage, Cancel, ImageBuilder, ImageFormat};
use crate::LaunchError;

// Bump when changes to the archive or mkfs flags require rebuilding cached images.
const CACHE_VERSION: &str = "v1";
const UUID: &str = "7ec5d735-cd00-4bb7-b76b-8fe37f3ede97";

/// Uses the system's image tools. Set `prefer_erofs` to false on nodes where
/// the kernel or monitor cannot use DAX. With EROFS preferred, a missing
/// binary selects SquashFS. An EROFS build error is reported to the caller.
pub struct FilesystemBuilder {
    pub prefer_erofs: bool,
    pub mkfs_erofs: PathBuf,
    pub mksquashfs: PathBuf,
    pub limits: Limits,
    /// Ends the build within a moment. A source ends its own reads.
    pub cancel: Cancel,
}

impl Default for FilesystemBuilder {
    fn default() -> Self {
        Self {
            prefer_erofs: true,
            mkfs_erofs: "mkfs.erofs".into(),
            mksquashfs: "mksquashfs".into(),
            limits: Limits::default(),
            cancel: Cancel::default(),
        }
    }
}

fn io_error(error: impl std::fmt::Display) -> LaunchError {
    LaunchError(format!("building OCI image: {error}"))
}

struct Staging(PathBuf);

impl Staging {
    fn new(parent: &Path) -> Result<Self, LaunchError> {
        let id = getrandom::u64().map_err(io_error)?;
        let path = parent.join(format!(".image-{id:016x}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(io_error)?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl FilesystemBuilder {
    /// Runs an image tool, and kills it when the build is cancelled.
    fn run(&self, tool: &mut Command) -> io::Result<ExitStatus> {
        let mut tool = tool.spawn()?;
        loop {
            if let Some(status) = tool.try_wait()? {
                return Ok(status);
            }
            if let Err(cancelled) = self.cancel.check() {
                let _ = tool.kill();
                tool.wait()?;
                return Err(cancelled);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn mkfs(
        &self,
        archive: &Archive<'_>,
        tar: &Path,
        output: &Path,
    ) -> Result<ImageFormat, LaunchError> {
        if self.prefer_erofs {
            archive
                .write_tar(tar, ImageFormat::Erofs, &self.cancel)
                .map_err(io_error)?;
            let mut tool = Command::new(&self.mkfs_erofs);
            // The merged tar has already applied whiteouts. Disable
            // inline file tails so the guest kernel can enable S_DAX.
            tool.args(["--tar=f", "-Enoinline_data", "-T", "0", "-U", UUID])
                .arg(output)
                .arg(tar)
                .stdin(Stdio::null())
                // It names every file it adds: a large image would fill Arca's log.
                .stdout(Stdio::null())
                .env_remove("SOURCE_DATE_EPOCH");
            match self.run(&mut tool) {
                Ok(status) if status.success() => return Ok(ImageFormat::Erofs),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(status) => return Err(io_error(format!("mkfs.erofs exited with {status}"))),
                Err(error) => return Err(io_error(error)),
            }
        }
        // SquashFS 4.6.1 resolves tar owner names against the build host and
        // lacks -numeric-owner. Supply only numeric IDs for every version.
        archive
            .write_tar(tar, ImageFormat::Squashfs, &self.cancel)
            .map_err(io_error)?;
        let mut tool = Command::new(&self.mksquashfs);
        tool.arg("-")
            .arg(output)
            .args([
                "-tar",
                "-default-uid",
                "0",
                "-default-gid",
                "0",
                "-default-mode",
                "0755",
                "-root-mode",
                "0755",
                "-root-uid",
                "0",
                "-root-gid",
                "0",
                "-noappend",
                "-mkfs-time",
                "0",
                "-all-time",
                "0",
                "-processors",
                "1",
                "-no-progress",
            ])
            .stdin(File::open(tar).map_err(io_error)?)
            .env_remove("SOURCE_DATE_EPOCH");
        let status = self.run(&mut tool).map_err(io_error)?;
        if status.success() {
            Ok(ImageFormat::Squashfs)
        } else {
            Err(io_error(format!("mksquashfs exited with {status}")))
        }
    }
}

impl ImageBuilder for FilesystemBuilder {
    fn build(
        &self,
        source: &dyn LayerSource,
        digest: &str,
        platform: &Platform<'_>,
        images_dir: &Path,
    ) -> Result<BuiltImage, LaunchError> {
        pull::sha256_hex(digest)?;
        fs::create_dir_all(images_dir).map_err(io_error)?;
        let (manifest, descriptors) = pull::descriptors(source, digest, platform)?;
        let hex = pull::sha256_hex(&manifest)?;
        let name = |format: ImageFormat| {
            images_dir.join(format!("{hex}.{CACHE_VERSION}.{}", format.extension()))
        };
        let formats: &[ImageFormat] = if self.prefer_erofs {
            &[ImageFormat::Erofs, ImageFormat::Squashfs]
        } else {
            &[ImageFormat::Squashfs]
        };
        for &format in formats {
            let path = name(format);
            match fs::symlink_metadata(&path) {
                Ok(meta)
                    if meta.is_file()
                        && meta.len() > 0
                        && meta.permissions().mode() & 0o7777 == 0o444 =>
                {
                    return Ok(BuiltImage { path, format });
                }
                Ok(_) => {
                    return Err(io_error(
                        "the existing OCI image is not an immutable regular file",
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(io_error(err)),
            }
        }
        let staging = Staging::new(images_dir)?;
        let layers = pull::layers(
            source,
            &descriptors,
            &staging.0,
            self.limits.bytes,
            &self.cancel,
        )?;
        let tar = staging.0.join("root.tar");
        let output = staging.0.join("image");
        let archive = Archive::with_limits(&layers, self.limits).map_err(io_error)?;
        let format = self.mkfs(&archive, &tar, &output)?;
        let path = name(format);
        let metadata = fs::symlink_metadata(&output).map_err(io_error)?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(io_error(
                "image tool did not produce a nonempty regular file",
            ));
        }
        fs::set_permissions(&output, fs::Permissions::from_mode(0o444)).map_err(io_error)?;
        File::open(&output)
            .and_then(|file| file.sync_all())
            .map_err(io_error)?;

        // Serialize publication so concurrent builds keep the backing inode
        // already shared by live VMs. Staging and the final path share a filesystem.
        let directory = File::open(images_dir).map_err(io_error)?;
        flock(&directory, FlockOperation::LockExclusive).map_err(io_error)?;
        match fs::symlink_metadata(&path) {
            Ok(meta)
                if meta.is_file()
                    && meta.len() > 0
                    && meta.permissions().mode() & 0o7777 == 0o444 => {}
            Ok(_) => {
                return Err(io_error(
                    "the existing OCI image is not an immutable regular file",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::rename(output, &path).map_err(io_error)?;
                directory.sync_all().map_err(io_error)?;
            }
            Err(error) => return Err(io_error(error)),
        }
        Ok(BuiltImage { path, format })
    }
}
