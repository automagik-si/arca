//! Verified OCI root filesystems. Registry transport belongs to the caller.
//! The builder reads plain tar and gzip layers directly. Optional zstd layers
//! require the zstd tool. Image creation uses erofs-utils with tar mode or
//! SquashFS tools with stdin tar support. Members are never extracted onto the host.

mod erofs;
mod flatten;
mod gzip;
mod pull;
mod tar;

pub use erofs::FilesystemBuilder;
pub use flatten::Limits;
pub use pull::{ImageConfig, LayerSource, Platform, image_config};

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::LaunchError;

/// Ends a build from another thread: a large image takes minutes to an hour.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    pub fn check(&self) -> io::Result<()> {
        if self.is_cancelled() {
            Err(io::Error::other("the build was cancelled"))
        } else {
            Ok(())
        }
    }
}

/// A file or pipe of a build, which gives an error once the build is cancelled.
struct Watched<T>(T, Cancel);

impl<T: Read> Read for Watched<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.1.check()?;
        self.0.read(bytes)
    }
}

impl<T: Write> Write for Watched<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.1.check()?;
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Erofs,
    Squashfs,
}

impl ImageFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Erofs => "erofs",
            Self::Squashfs => "squashfs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltImage {
    pub path: PathBuf,
    pub format: ImageFormat,
}

pub trait ImageBuilder {
    /// Build from a pinned OCI manifest (or index for the requested platform).
    fn build(
        &self,
        source: &dyn LayerSource,
        digest: &str,
        platform: &Platform,
        images_dir: &Path,
    ) -> Result<BuiltImage, LaunchError>;
}
