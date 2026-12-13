//! Installed arca.import/v1 plugins.
use crate::{PROTOCOL, methods_ok};
pub use arca_plugin_host::discovery::Manifest;
use arca_plugin_host::discovery::{self, Protocol};
use std::{io, path::Path};

pub enum ImportV1 {}

impl Protocol for ImportV1 {
    const IMAGE_NAME: &'static str = "arca-import";

    fn accepts(manifest: &Manifest) -> bool {
        manifest.protocol == PROTOCOL && methods_ok(&manifest.capabilities)
    }
}

pub type Verified = discovery::Verified<ImportV1>;

pub fn list(path: &Path) -> io::Result<serde_json::Value> {
    discovery::list::<ImportV1>(path)
}
