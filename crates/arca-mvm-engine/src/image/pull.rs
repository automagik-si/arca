use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{flatten::MAX_TAR_BYTES, gzip};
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
    layers: Option<Vec<Descriptor>>,
    manifests: Option<Vec<Descriptor>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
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

fn descriptors(
    source: &dyn LayerSource,
    digest: &str,
    platform: &Platform<'_>,
) -> Result<(String, Vec<Descriptor>), LaunchError> {
    let index = match document(source, digest, None)? {
        Document {
            layers: Some(layers),
            manifests: None,
            ..
        } => return Ok((digest.to_owned(), layers)),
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
        Document {
            layers: Some(layers),
            manifests: None,
            ..
        } => Ok((entry.digest.clone(), layers)),
        _ => Err(LaunchError(
            "OCI index entry is not an image manifest".into(),
        )),
    }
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
    let mut stdout = child.stdout.take().expect("piped zstd stdout");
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
    digest: &str,
    platform: &Platform<'_>,
    staging: &Path,
) -> Result<(String, Vec<PathBuf>), LaunchError> {
    let (manifest, layers) = descriptors(source, digest, platform)?;
    let mut paths = Vec::with_capacity(layers.len());
    let mut remaining = MAX_TAR_BYTES;
    for (index, layer) in layers.iter().enumerate() {
        let tar = staging.join(format!("layer-{index}.tar"));
        let encoding = encoding(&layer.media_type)?;
        let max_blob = if matches!(encoding, Encoding::Tar) {
            remaining
        } else {
            MAX_TAR_BYTES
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
                    gzip::decode(BufReader::new(input), output, remaining).map_err(io_error)?
                }
                Encoding::Zstd => decode_zstd(&blob, output, remaining, layer)?,
                Encoding::Tar => unreachable!(),
            };
            std::fs::remove_file(blob).map_err(io_error)?;
            size
        };
        remaining -= size;
        paths.push(tar);
    }
    Ok((manifest, paths))
}
