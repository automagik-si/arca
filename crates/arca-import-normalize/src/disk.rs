//! Offline disk layout detection. qemu receives an explicit local block graph;
//! an embedded backing filename or external data file never selects a host file.
use super::{MAX_BYTES, bad};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub fn fresh(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .mode(0o600)
        .open(path)
}
pub fn qcow(path: &Path) -> io::Result<bool> {
    let mut magic = [0; 4];
    File::open(path)?.read_exact(&mut magic)?;
    Ok(magic == *b"QFI\xfb")
}
/// Paths are supplied by the operator, top to base, independently of guest metadata.
pub fn block_graph(paths: &[PathBuf]) -> io::Result<(Value, u64)> {
    if paths.is_empty() || paths.len() > 32 {
        return Err(bad("invalid backing chain length"));
    }
    let mut backing = None;
    let mut bytes = 0;
    for path in paths.iter().rev() {
        let path = path.canonicalize()?;
        let mut f = File::open(&path)?;
        if !f.metadata()?.is_file() {
            return Err(bad("expected regular block image"));
        }
        let file = json!({"driver":"file","filename":path});
        let node = if qcow(&path)? {
            let mut h = [0; 104];
            f.read_exact(&mut h)?;
            let version = u32::from_be_bytes(h[4..8].try_into().unwrap());
            let has_backing = u64::from_be_bytes(h[8..16].try_into().unwrap()) != 0;
            if !matches!(version, 2 | 3)
                || has_backing != backing.is_some()
                || version == 3 && u64::from_be_bytes(h[72..80].try_into().unwrap()) & !1 != 0
            {
                return Err(bad(
                    "unsupported qcow2 features or missing explicit backing image",
                ));
            }
            bytes = u64::from_be_bytes(h[24..32].try_into().unwrap());
            json!({"driver":"qcow2","file":file,"backing":backing})
        } else {
            if backing.is_some() {
                return Err(bad("raw image cannot have a backing file"));
            }
            bytes = f.metadata()?.len();
            json!({"driver":"raw","file":file})
        };
        if !(2048..=MAX_BYTES).contains(&bytes) {
            return Err(bad("image exceeds capacity limits"));
        }
        backing = Some(node);
    }
    Ok((backing.unwrap(), bytes))
}
pub fn convert(graph: &Value, out: &Path) -> io::Result<()> {
    if !Command::new("qemu-img")
        .args(["convert", "-O", "raw"])
        .arg(format!("json:{graph}"))
        .arg(out)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success()
    {
        return Err(bad("offline qcow2 conversion failed"));
    }
    Ok(())
}
pub fn superblock(file: &mut File, offset: u64) -> io::Result<Option<(u64, bool)>> {
    file.seek(SeekFrom::Start(
        offset
            .checked_add(1024)
            .ok_or_else(|| bad("partition overflow"))?,
    ))?;
    let mut b = [0; 1024];
    if file.read_exact(&mut b).is_err() || b[56..58] != [0x53, 0xef] {
        return Ok(None);
    }
    let le = |i| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let blocks = u64::from(le(4))
        + if le(96) & 0x80 != 0 {
            u64::from(le(336)) << 32
        } else {
            0
        };
    let shift = le(24);
    if shift > 6 || blocks == 0 {
        return Err(bad("invalid ext4 geometry"));
    }
    let size = blocks
        .checked_mul(1024 << shift)
        .filter(|s| *s <= MAX_BYTES)
        .ok_or_else(|| bad("invalid ext4 capacity"))?;
    Ok(Some((
        size,
        le(96) & 4 != 0 || u16::from_le_bytes([b[58], b[59]]) != 1,
    )))
}
pub fn ranges(path: &Path) -> io::Result<Vec<(u64, u64)>> {
    let mut disk = File::open(path)?;
    let len = disk.metadata()?.len();
    if let Some((size, _)) = superblock(&mut disk, 0)?
        && size <= len
    {
        return Ok(vec![(0, size)]);
    }
    let mut table = Command::new("sfdisk");
    // A regular file has no block-device ioctl from which to learn its sector size.
    let mut signature = [0; 8];
    disk.seek(SeekFrom::Start(512))?;
    disk.read_exact(&mut signature)?;
    if &signature != b"EFI PART" && len >= 4104 {
        disk.seek(SeekFrom::Start(4096))?;
        disk.read_exact(&mut signature)?;
        if &signature == b"EFI PART" {
            table.args(["--sector-size", "4096"]);
        }
    }
    let out = super::bounded(table.arg("--json").arg(path), 1 << 20)?;
    let table: Value = serde_json::from_slice(&out)?;
    let t = &table["partitiontable"];
    let sector = t["sectorsize"]
        .as_u64()
        .filter(|n| matches!(n, 512 | 4096))
        .ok_or_else(|| bad("unknown sector size"))?;
    if t["unit"] != "sectors" || !matches!(t["label"].as_str(), Some("gpt" | "dos")) {
        return Err(bad("unsupported partition table"));
    }
    let mut ranges = Vec::new();
    for part in t["partitions"]
        .as_array()
        .ok_or_else(|| bad("missing partitions"))?
    {
        let field = |k: &str| {
            part[k]
                .as_u64()
                .and_then(|n| n.checked_mul(sector))
                .ok_or_else(|| bad("invalid partition range"))
        };
        let start = field("start")?;
        let length = field("size")?;
        if start.checked_add(length).is_none_or(|end| end > len) {
            return Err(bad("partition exceeds disk capacity"));
        }
        if let Some((size, _)) = superblock(&mut disk, start)?
            && size <= length
        {
            ranges.push((start, size));
        }
    }
    Ok(ranges)
}
pub fn sparse_copy(input: &Path, output: &Path, start: u64, size: u64) -> io::Result<()> {
    let mut f = File::open(input)?;
    f.seek(SeekFrom::Start(start))?;
    let mut out = fresh(output)?;
    let mut left = size;
    let mut buf = vec![0; 128 << 10];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        if buf[..n].iter().all(|b| *b == 0) {
            out.seek(SeekFrom::Current(n as i64))?;
        } else {
            out.write_all(&buf[..n])?;
        }
        left -= n as u64;
    }
    out.set_len(size)?;
    out.sync_all()
}
