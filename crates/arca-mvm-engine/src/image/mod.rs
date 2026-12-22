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

use std::path::{Path, PathBuf};

use crate::LaunchError;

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
