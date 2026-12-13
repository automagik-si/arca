use super::*;
use crate::rpc::Session;
use base64::{Engine, engine::general_purpose::STANDARD};
use rustix::fs::OFlags;
use serde_json::json;
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

pub fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != rustix::process::geteuid().as_raw() {
        return Err(invalid("expected a private staging directory"));
    }
    Ok(())
}
pub fn private_file(path: &Path, new: bool) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .create_new(new)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(invalid("expected a private staging file"));
    }
    Ok(f)
}
/// The staging directory is locked for the whole apply. The on-disk length is the byte
/// cursor. Re-read and verify the entire prefix before returning a completed receipt.
pub async fn extract(
    client: &mut Session,
    disk: &Artifact,
    digest: &str,
    path: &Path,
    resume: bool,
) -> io::Result<Receipt> {
    let mut out = private_file(path, false)?;
    if !resume {
        out.set_len(0)?;
    }
    let mut cursor = out.seek(SeekFrom::End(0))?;
    if cursor > disk.expected_bytes {
        return Err(invalid("invalid local cursor"));
    }
    loop {
        let chunk: Chunk = client
            .call(
                "extract",
                json!({"planDigest":digest,"artifactId":disk.id,"cursor":cursor}),
            )
            .await?;
        let data = STANDARD
            .decode(chunk.data)
            .map_err(|_| invalid("invalid chunk encoding"))?;
        let next = cursor
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid("invalid cursor"))?;
        if chunk.cursor != cursor
            || chunk.next_cursor != next
            || next > disk.expected_bytes
            || data.len() > CHUNK
            || (data.is_empty() && next != disk.expected_bytes)
            || sha(&data) != chunk.sha256
            || (next == disk.expected_bytes) != chunk.final_sha256.is_some()
        {
            return Err(invalid("invalid extraction chunk"));
        }
        if data.iter().all(|b| *b == 0) {
            out.set_len(next)?;
            out.seek(SeekFrom::Start(next))?;
        } else {
            out.write_all(&data)?;
        }
        cursor = next;
        if let Some(expected) = chunk.final_sha256 {
            out.sync_data()?;
            out.rewind()?;
            let actual = hash_reader(&out)?;
            if actual != expected || disk.expected_sha256.as_ref().is_some_and(|s| s != &actual) {
                return Err(invalid("final artifact SHA-256 mismatch"));
            }
            return Ok(Receipt {
                plan_digest: digest.into(),
                artifact_id: disk.id.clone(),
                bytes: cursor,
                sha256: actual,
            });
        }
    }
}
