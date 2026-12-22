use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Cancel, Watched, gzip};
use crate::LaunchError;

const MAX_MANIFEST: u64 = 4 << 20;

pub trait LayerSource {
    fn manifest(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError>;
    fn blob(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError>;
}

#[derive(Debug, Clone, Copy)]
pub struct Platform<'a> {
    pub os: &'a str,
    pub architecture: &'a str,
    pub variant: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Document {
    schema_version: u32,
    config: Option<Descriptor>,
    layers: Option<Vec<Descriptor>>,
    manifests: Option<Vec<Descriptor>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Descriptor {
    digest: String,
    size: u64,
    media_type: String,
    platform: Option<DescriptorPlatform>,
}

#[derive(Deserialize)]
struct DescriptorPlatform {
    os: String,
    architecture: String,
    variant: Option<String>,
}

pub(super) fn sha256_hex(digest: &str) -> Result<&str, LaunchError> {
    if arca_fc_agent::is_digest(digest) {
        Ok(&digest[7..])
    } else {
        Err(LaunchError(
            "expected a pinned lowercase SHA-256 OCI digest".into(),
        ))
    }
}

fn io_error(error: io::Error) -> LaunchError {
    LaunchError(format!("OCI image: {error}"))
}

fn verify(digest: &str, actual: impl AsRef<[u8]>) -> Result<(), LaunchError> {
    let actual = actual
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if sha256_hex(digest)? == actual {
        Ok(())
    } else {
        Err(LaunchError(format!(
            "OCI digest mismatch for {digest}: got sha256:{actual}"
        )))
    }
}

fn document(
    source: &dyn LayerSource,
    digest: &str,
    size: Option<u64>,
) -> Result<Document, LaunchError> {
    sha256_hex(digest)?;
    let mut data = Vec::new();
    source
        .manifest(digest)?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut data)
        .map_err(io_error)?;
    if data.len() as u64 > MAX_MANIFEST || size.is_some_and(|size| size != data.len() as u64) {
        return Err(LaunchError(format!(
            "invalid OCI manifest size for {digest}"
        )));
    }
    verify(digest, Sha256::digest(&data))?;
    let document: Document = serde_json::from_slice(&data)
        .map_err(|error| LaunchError(format!("invalid OCI manifest {digest}: {error}")))?;
    if document.schema_version != 2 {
        return Err(LaunchError("unsupported OCI manifest schema".into()));
    }
    Ok(document)
}

fn resolve(
    source: &dyn LayerSource,
    digest: &str,
    platform: &Platform<'_>,
) -> Result<(String, Document), LaunchError> {
    let index = match document(source, digest, None)? {
        leaf @ Document {
            layers: Some(_),
            manifests: None,
            ..
        } => return Ok((digest.to_owned(), leaf)),
        Document {
            layers: None,
            manifests: Some(index),
            ..
        } => index,
        _ => {
            return Err(LaunchError(
                "expected an OCI image manifest or index".into(),
            ));
        }
    };
    let mut matching = index.iter().filter(|entry| {
        entry.platform.as_ref().is_some_and(|candidate| {
            candidate.os == platform.os
                && candidate.architecture == platform.architecture
                && (platform.variant.is_none() || candidate.variant.as_deref() == platform.variant)
        })
    });
    let entry = matching.next().ok_or_else(|| {
        LaunchError("OCI index has no manifest for the requested platform".into())
    })?;
    if matching.next().is_some() {
        return Err(LaunchError(
            "OCI index platform selection is ambiguous".into(),
        ));
    }
    match document(source, &entry.digest, Some(entry.size))? {
        leaf @ Document {
            layers: Some(_),
            manifests: None,
            ..
        } => Ok((entry.digest.clone(), leaf)),
        _ => Err(LaunchError(
            "OCI index entry is not an image manifest".into(),
        )),
    }
}

pub(super) fn descriptors(
    source: &dyn LayerSource,
    digest: &str,
    platform: &Platform<'_>,
) -> Result<(String, Vec<Descriptor>), LaunchError> {
    let (manifest, document) = resolve(source, digest, platform)?;
    Ok((manifest, document.layers.expect("resolved image manifest")))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct ImageConfig {
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub env: Option<Vec<String>>,
    pub working_dir: String,
    pub user: String,
}

pub fn image_config(
    source: &dyn LayerSource,
    digest: &str,
    platform: &Platform<'_>,
) -> Result<ImageConfig, LaunchError> {
    #[derive(Deserialize)]
    struct ConfigBlob {
        config: ImageConfig,
    }
    let (_, manifest) = resolve(source, digest, platform)?;
    let config = manifest
        .config
        .ok_or_else(|| LaunchError("OCI image has no config".into()))?;
    sha256_hex(&config.digest)?;
    if config.size > MAX_MANIFEST {
        return Err(LaunchError(
            "OCI image config exceeds its size limit".into(),
        ));
    }
    let mut bytes = Vec::new();
    source
        .blob(&config.digest)?
        .take(config.size + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 != config.size {
        return Err(LaunchError("OCI image config size mismatch".into()));
    }
    verify(&config.digest, Sha256::digest(&bytes))?;
    let blob: ConfigBlob = serde_json::from_slice(&bytes)
        .map_err(|_| LaunchError("invalid OCI image config".into()))?;
    Ok(blob.config)
}

fn fetch(source: &dyn LayerSource, layer: &Descriptor, path: &Path) -> Result<(), LaunchError> {
    sha256_hex(&layer.digest)?;
    let mut input = source
        .blob(&layer.digest)?
        .take(layer.size.saturating_add(1));
    let mut output = File::create(path).map_err(io_error)?;
    let mut hash = Sha256::new();
    let mut count = 0;
    let mut buf = [0; 64 * 1024];
    loop {
        let n = input.read(&mut buf).map_err(io_error)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        hash.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(io_error)?;
    }
    if count != layer.size {
        return Err(LaunchError(format!(
            "OCI layer size mismatch for {}",
            layer.digest
        )));
    }
    verify(&layer.digest, hash.finalize())?;
    Ok(())
}

enum Encoding {
    Tar,
    Gzip,
    Zstd,
}

fn encoding(media_type: &str) -> Result<Encoding, LaunchError> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => Ok(Encoding::Tar),
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip"
        | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" => Ok(Encoding::Gzip),
        "application/vnd.oci.image.layer.v1.tar+zstd"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" => Ok(Encoding::Zstd),
        _ => Err(LaunchError(format!(
            "unsupported OCI layer media type {media_type}"
        ))),
    }
}

fn decode_zstd(
    blob: &Path,
    mut output: File,
    limit: u64,
    layer: &Descriptor,
    cancel: &Cancel,
) -> Result<u64, LaunchError> {
    let mut child = Command::new("zstd")
        .args(["-dc", "--"])
        .arg(blob)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| {
            LaunchError(format!("cannot run zstd for {}: {error}", layer.media_type))
        })?;
    let stdout = child.stdout.take().expect("piped zstd stdout");
    let mut stdout = Watched(stdout, cancel.clone());
    let mut copy = || -> io::Result<u64> {
        let size = io::copy(&mut (&mut stdout).take(limit), &mut output)?;
        if stdout.read(&mut [0])? != 0 {
            return Err(io::Error::other(
                "uncompressed OCI layer exceeds byte limit",
            ));
        }
        Ok(size)
    };
    let result = copy();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(io_error)?;
    let size = result.map_err(io_error)?;
    if !status.success() {
        return Err(LaunchError(format!(
            "zstd could not decode OCI layer {}",
            layer.digest
        )));
    }
    Ok(size)
}

pub(super) fn layers(
    source: &dyn LayerSource,
    layers: &[Descriptor],
    staging: &Path,
    max_bytes: u64,
    cancel: &Cancel,
) -> Result<Vec<PathBuf>, LaunchError> {
    // Unpacked they are no smaller than this, so an image that cannot fit is refused before its first byte.
    let packed = layers
        .iter()
        .fold(0_u64, |sum, layer| sum.saturating_add(layer.size));
    if packed > max_bytes {
        return Err(LaunchError(format!(
            "the OCI layers exceed the byte limit: packed they are {} MiB",
            packed >> 20
        )));
    }
    let mut paths = Vec::with_capacity(layers.len());
    let mut remaining = max_bytes;
    for (index, layer) in layers.iter().enumerate() {
        let tar = staging.join(format!("layer-{index}.tar"));
        let encoding = encoding(&layer.media_type)?;
        let max_blob = if matches!(encoding, Encoding::Tar) {
            remaining
        } else {
            max_bytes
        };
        if layer.size > max_blob {
            return Err(LaunchError("OCI layer exceeds byte limit".into()));
        }
        let size = if matches!(encoding, Encoding::Tar) {
            fetch(source, layer, &tar)?;
            layer.size
        } else {
            let blob = staging.join("compressed");
            fetch(source, layer, &blob)?;
            let output = File::create(&tar).map_err(io_error)?;
            let size = match encoding {
                Encoding::Gzip => {
                    let input = File::open(&blob).map_err(io_error)?;
                    let input = BufReader::new(Watched(input, cancel.clone()));
                    gzip::decode(input, output, remaining).map_err(io_error)?
                }
                Encoding::Zstd => decode_zstd(&blob, output, remaining, layer, cancel)?,
                Encoding::Tar => unreachable!(),
            };
            std::fs::remove_file(blob).map_err(io_error)?;
            size
        };
        remaining -= size;
        paths.push(tar);
    }
    Ok(paths)
}
