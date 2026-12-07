//! Snapshot-backed extent discovery and positioned staging I/O.
#![forbid(unsafe_code)]

use arca_runners::firecracker::helper::workspace::validate_block_device_path;
use arca_storage::{
    CephRbdConfig, CommandRunner, SnapshotName, StorageError, VolumeId, drbd::valid_lv_name,
    valid_identifier,
};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, Seek, SeekFrom},
    os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ExtentKind {
    Data,
    Zero,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct BlockExtent {
    pub offset: u64,
    pub len: u64,
    pub kind: ExtentKind,
}

pub fn validate_extents(extents: &[BlockExtent], bytes: u64) -> io::Result<()> {
    let mut end = 0;
    for extent in extents {
        end = checked_end(extent.offset, extent.len, end, bytes)?;
    }
    Ok(())
}

pub(crate) fn checked_end(offset: u64, len: u64, min_offset: u64, bytes: u64) -> io::Result<u64> {
    offset
        .checked_add(len)
        .filter(|end| offset >= min_offset && len > 0 && *end <= bytes)
        .ok_or_else(|| invalid("invalid, overlapping or out-of-bounds extent"))
}

pub trait BlockDeltaSource: Send {
    fn total_bytes(&self) -> u64;
    fn snapshot_create(&mut self, name: &str) -> io::Result<()>;
    fn extents(&mut self, previous: Option<&str>, snapshot: &str) -> io::Result<Vec<BlockExtent>>;
    fn read_exact_at(&mut self, snapshot: &str, offset: u64, bytes: &mut [u8]) -> io::Result<()>;
    fn snapshot_remove(&mut self, name: &str) -> io::Result<()>;
}

/// A destination inaccessible to guests until the checksum and fencing barriers.
pub trait BlockDeltaTarget: Send {
    fn total_bytes(&mut self) -> io::Result<u64>;
    fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()>;
    fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
    /// The exact path that cutover must attach when staging directly on a device.
    fn staged_device(&self) -> Option<&Path> {
        None
    }
    /// Close the writer and release mappings owned by the staging adapter.
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn zero(&mut self, offset: u64, len: u64) -> io::Result<()> {
        write_zeros(offset, len, |offset, bytes| {
            self.write_all_at(offset, bytes)
        })
    }
}

fn write_zeros(
    mut offset: u64,
    mut len: u64,
    mut write: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    offset
        .checked_add(len)
        .ok_or_else(|| invalid("zero extent overflow"))?;
    let zero = [0; 65536];
    while len > 0 {
        let n = len.min(zero.len() as u64);
        write(offset, &zero[..n as usize])?;
        offset += n;
        len -= n;
    }
    Ok(())
}

fn name(s: &str) -> io::Result<()> {
    if s.len() <= 128 && valid_identifier(s) {
        Ok(())
    } else {
        Err(invalid("invalid storage identifier"))
    }
}

fn lvm_name(s: &str) -> io::Result<()> {
    if valid_lv_name(s, 127) {
        Ok(())
    } else {
        Err(invalid("invalid or reserved LVM identifier"))
    }
}

fn command(runner: &dyn CommandRunner, program: &str, args: &[&str]) -> io::Result<String> {
    let output = runner.run(program, args).map_err(io::Error::other)?;
    if output.status_code != 0 {
        return Err(io::Error::other(StorageError::CommandFailed {
            program: program.into(),
            status_code: output.status_code,
            stderr: output.stderr,
        }));
    }
    Ok(output.stdout)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Exists {
    Bool(bool),
    Text(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RbdExtent {
    offset: u64,
    length: u64,
    exists: Exists,
}

pub fn parse_rbd_diff(json: &str, total_bytes: u64) -> io::Result<Vec<BlockExtent>> {
    let entries: Vec<RbdExtent> = serde_json::from_str(json).map_err(io::Error::other)?;
    let mut extents = Vec::with_capacity(entries.len());
    for entry in entries {
        let kind = match entry.exists {
            Exists::Bool(true) => ExtentKind::Data,
            Exists::Bool(false) => ExtentKind::Zero,
            Exists::Text(value) => match value.as_str() {
                "true" => ExtentKind::Data,
                "false" => ExtentKind::Zero,
                _ => return Err(invalid("invalid RBD extent exists value")),
            },
        };
        extents.push(BlockExtent {
            offset: entry.offset,
            len: entry.length,
            kind,
        });
    }
    validate_extents(&extents, total_bytes)?;
    Ok(extents)
}

struct RbdSnapshot {
    device: Option<PathBuf>,
    file: Option<File>,
}

pub struct CephRbdDeltaSource {
    runner: Arc<dyn CommandRunner>,
    image: String,
    connection: Vec<String>,
    bytes: u64,
    snapshots: BTreeMap<String, RbdSnapshot>,
}

impl CephRbdDeltaSource {
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        pool: &str,
        image: &str,
        bytes: u64,
    ) -> io::Result<Self> {
        name(pool)?;
        name(image)?;
        Ok(Self {
            runner,
            image: format!("{pool}/{image}"),
            connection: Vec::new(),
            bytes,
            snapshots: BTreeMap::new(),
        })
    }

    /// Use the same cluster, namespace and client as the workspace storage backend.
    pub fn for_volume(
        runner: Arc<dyn CommandRunner>,
        config: &CephRbdConfig,
        volume: &VolumeId,
        bytes: u64,
    ) -> io::Result<Self> {
        let (image, connection) = configured_rbd(config, volume)?;
        Ok(Self {
            runner,
            image,
            connection,
            bytes,
            snapshots: BTreeMap::new(),
        })
    }
}

impl BlockDeltaSource for CephRbdDeltaSource {
    fn total_bytes(&self) -> u64 {
        self.bytes
    }

    fn snapshot_create(&mut self, name_: &str) -> io::Result<()> {
        SnapshotName::new(name_).map_err(io::Error::other)?;
        rbd(
            &*self.runner,
            &self.connection,
            &["snap", "create", &format!("{}@{name_}", self.image)],
        )?;
        self.snapshots.insert(
            name_.into(),
            RbdSnapshot {
                device: None,
                file: None,
            },
        );
        Ok(())
    }

    fn extents(&mut self, previous: Option<&str>, snapshot: &str) -> io::Result<Vec<BlockExtent>> {
        if !self.snapshots.contains_key(snapshot)
            || previous.is_some_and(|p| !self.snapshots.contains_key(p))
        {
            return Err(invalid("unknown RBD migration snapshot"));
        }
        let address = format!("{}@{snapshot}", self.image);
        let mut args = vec!["diff", "--format", "json"];
        if let Some(previous) = previous {
            args.extend(["--from-snap", previous]);
        }
        args.push(&address);
        parse_rbd_diff(&rbd(&*self.runner, &self.connection, &args)?, self.bytes)
    }

    fn read_exact_at(&mut self, snapshot: &str, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        checked_end(offset, bytes.len() as u64, 0, self.bytes)?;
        let entry = self
            .snapshots
            .get_mut(snapshot)
            .ok_or_else(|| invalid("unknown RBD migration snapshot"))?;
        if entry.device.is_none() {
            let device = rbd(
                &*self.runner,
                &self.connection,
                &["map", "--read-only", &format!("{}@{snapshot}", self.image)],
            )?;
            entry.device = Some(rbd_path(&device)?);
        }
        if entry.file.is_none() {
            let mut file = File::open(entry.device.as_ref().expect("mapped device"))?;
            if file.seek(SeekFrom::End(0))? != self.bytes {
                return Err(invalid(
                    "RBD snapshot capacity differs from the migration volume",
                ));
            }
            entry.file = Some(file);
        }
        entry
            .file
            .as_ref()
            .expect("opened snapshot")
            .read_exact_at(bytes, offset)
    }

    fn snapshot_remove(&mut self, name: &str) -> io::Result<()> {
        let entry = self
            .snapshots
            .get_mut(name)
            .ok_or_else(|| invalid("unknown RBD migration snapshot"))?;
        entry.file = None;
        if let Some(device) = &entry.device {
            rbd(
                &*self.runner,
                &self.connection,
                &["unmap", device.to_str().expect("validated ASCII path")],
            )?;
            entry.device = None;
        }
        rbd(
            &*self.runner,
            &self.connection,
            &["snap", "rm", &format!("{}@{name}", self.image)],
        )?;
        self.snapshots.remove(name);
        Ok(())
    }
}

fn configured_rbd(config: &CephRbdConfig, volume: &VolumeId) -> io::Result<(String, Vec<String>)> {
    let image = format!("{}{volume}", config.image_prefix);
    for component in [
        &config.cluster,
        &config.client_id,
        &config.pool,
        &config.namespace,
        &image,
    ] {
        name(component)?;
    }
    Ok((
        format!("{}/{}/{image}", config.pool, config.namespace),
        vec![
            "--cluster".into(),
            config.cluster.clone(),
            "--id".into(),
            config.client_id.clone(),
        ],
    ))
}

fn rbd_path(path: &str) -> io::Result<PathBuf> {
    let path = path.trim();
    if !path.starts_with("/dev/rbd") {
        return Err(invalid("expected an RBD block device"));
    }
    let path = PathBuf::from(path);
    arca_runners::firecracker::helper::workspace::validate_block_device_path(&path)
        .map_err(io::Error::other)?;
    Ok(path)
}

fn rbd(runner: &dyn CommandRunner, connection: &[String], args: &[&str]) -> io::Result<String> {
    let argv: Vec<_> = connection
        .iter()
        .map(String::as_str)
        .chain(args.iter().copied())
        .collect();
    command(runner, "rbd", &argv)
}

#[derive(Default)]
struct ThinSnapshot {
    id: Option<u32>,
    file: Option<File>,
}

/// Snapshot a plain thin LV, or an external-metadata LV whose full contents
/// equal the guest payload. An internal-metadata DRBD backing LV includes
/// DRBD metadata and must never be read through this adapter.
pub struct LvmThinDeltaSource {
    // Snapshots are private to one move and identified independently of their device paths.
    vg: String,
    pool: String,
    lv: String,
    bytes: u64,
    snapshots: BTreeMap<String, ThinSnapshot>,
    runner: Arc<dyn CommandRunner>,
}

impl LvmThinDeltaSource {
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        vg: &str,
        pool: &str,
        lv: &str,
        bytes: u64,
    ) -> io::Result<Self> {
        for component in [vg, pool, lv] {
            lvm_name(component)?;
        }
        Ok(Self {
            vg: vg.into(),
            pool: pool.into(),
            lv: lv.into(),
            bytes,
            snapshots: BTreeMap::new(),
            runner,
        })
    }

    fn snapshot_id(&mut self, name: &str) -> io::Result<u32> {
        let entry = self
            .snapshots
            .get_mut(name)
            .ok_or_else(|| invalid("unknown thin migration snapshot"))?;
        if let Some(id) = entry.id {
            return Ok(id);
        }
        let volume = format!("{}/{name}", self.vg);
        let output = command(
            &*self.runner,
            "lvs",
            &["--noheadings", "-o", "thin_id", &volume],
        )?;
        let id = output.trim().parse::<u32>().map_err(io::Error::other)?;
        entry.id = Some(id);
        Ok(id)
    }
}

fn mapper(vg: &str, lv: &str) -> String {
    format!("{}-{}", vg.replace('-', "--"), lv.replace('-', "--"))
}

struct MetadataSnapshot<'a> {
    runner: &'a dyn CommandRunner,
    pool: &'a str,
    active: bool,
}

impl<'a> MetadataSnapshot<'a> {
    fn reserve(runner: &'a dyn CommandRunner, pool: &'a str) -> io::Result<Self> {
        command(
            runner,
            "dmsetup",
            &["message", pool, "0", "reserve_metadata_snap"],
        )?;
        Ok(Self {
            runner,
            pool,
            active: true,
        })
    }

    fn release(&mut self) -> io::Result<()> {
        command(
            self.runner,
            "dmsetup",
            &["message", self.pool, "0", "release_metadata_snap"],
        )?;
        self.active = false;
        Ok(())
    }
}
impl Drop for MetadataSnapshot<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.release();
        }
    }
}

impl BlockDeltaSource for LvmThinDeltaSource {
    fn total_bytes(&self) -> u64 {
        self.bytes
    }

    fn snapshot_create(&mut self, name: &str) -> io::Result<()> {
        lvm_name(name)?;
        let volume = format!("{}/{}", self.vg, self.lv);
        command(
            &*self.runner,
            "lvcreate",
            &["-s", "-kn", &volume, "-n", name],
        )?;
        self.snapshots.insert(name.into(), ThinSnapshot::default());
        Ok(())
    }

    fn extents(&mut self, previous: Option<&str>, snapshot: &str) -> io::Result<Vec<BlockExtent>> {
        let left = self.snapshot_id(previous.unwrap_or(snapshot))?.to_string();
        let right = self.snapshot_id(snapshot)?.to_string();
        let dev = mapper(&self.vg, &self.pool);
        let pool = format!("{dev}-tpool");
        let metadata = format!("/dev/mapper/{dev}_tmeta");
        let runner = &*self.runner;
        let mut reserved = MetadataSnapshot::reserve(runner, &pool)?;
        let result = command(
            runner,
            "thin_delta",
            &[
                "--metadata-snap",
                "--thin1",
                &left,
                "--thin2",
                &right,
                &metadata,
            ],
        )
        .and_then(|xml| parse_thin_delta(&xml, self.bytes, previous.is_none()));
        match (result, reserved.release()) {
            (Ok(extents), Ok(())) => Ok(extents),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(cause), Err(release)) => Err(io::Error::other(format!(
                "{cause}; releasing metadata snapshot: {release}"
            ))),
        }
    }

    fn read_exact_at(&mut self, snapshot: &str, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        checked_end(offset, bytes.len() as u64, 0, self.bytes)?;
        let entry = self
            .snapshots
            .get_mut(snapshot)
            .ok_or_else(|| invalid("unknown thin migration snapshot"))?;
        if entry.file.is_none() {
            let mut file = File::open(format!("/dev/{}/{snapshot}", self.vg))?;
            if file.seek(SeekFrom::End(0))? != self.bytes {
                return Err(invalid(
                    "thin snapshot capacity differs from the migration volume",
                ));
            }
            entry.file = Some(file);
        }
        entry
            .file
            .as_ref()
            .expect("opened snapshot")
            .read_exact_at(bytes, offset)
    }

    fn snapshot_remove(&mut self, name: &str) -> io::Result<()> {
        let entry = self
            .snapshots
            .get_mut(name)
            .ok_or_else(|| invalid("unknown thin migration snapshot"))?;
        entry.file = None;
        command(
            &*self.runner,
            "lvremove",
            &["-f", &format!("{}/{name}", self.vg)],
        )?;
        self.snapshots.remove(name);
        Ok(())
    }
}

fn attribute(element: &BytesStart<'_>, key: &str) -> io::Result<u64> {
    let attr = element
        .try_get_attribute(key)
        .map_err(io::Error::other)?
        .ok_or_else(|| invalid("missing thin_delta numeric attribute"))?;
    attr.value.parse().map_err(io::Error::other)
}

pub fn parse_thin_delta(
    xml: &str,
    total_bytes: u64,
    initial: bool,
) -> io::Result<Vec<BlockExtent>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut state = 0;
    let mut block_size = 0;
    let mut extents = Vec::new();
    let mut previous_end = 0;
    loop {
        match reader.read_event().map_err(io::Error::other)? {
            Event::Start(tag) if state == 0 && tag.name().as_ref() == "superblock" => {
                block_size = attribute(&tag, "data_block_size")?
                    .checked_mul(512)
                    .filter(|&n| n != 0)
                    .ok_or_else(|| invalid("invalid thin block size"))?;
                state = 1;
            }
            Event::Start(tag) if state == 1 && tag.name().as_ref() == "diff" => state = 2,
            Event::Empty(tag) if state == 1 && tag.name().as_ref() == "diff" => state = 3,
            Event::Empty(tag) if state == 2 => {
                let kind = match tag.name().as_ref() {
                    "different" | "right_only" => Some(ExtentKind::Data),
                    "left_only" => Some(ExtentKind::Zero),
                    "same" => initial.then_some(ExtentKind::Data),
                    _ => return Err(invalid("unknown thin_delta entry")),
                };
                let offset = attribute(&tag, "begin")?
                    .checked_mul(block_size)
                    .ok_or_else(|| invalid("thin extent offset overflow"))?;
                let len = attribute(&tag, "length")?
                    .checked_mul(block_size)
                    .ok_or_else(|| invalid("thin extent length overflow"))?;
                let allocated_end = offset
                    .checked_add(len)
                    .ok_or_else(|| invalid("thin extent end overflow"))?;
                if allocated_end.saturating_sub(total_bytes) >= block_size {
                    return Err(invalid("thin extent beyond volume size"));
                }
                let len = allocated_end.min(total_bytes).saturating_sub(offset);
                previous_end = checked_end(offset, len, previous_end, total_bytes)?;
                if let Some(kind) = kind {
                    extents.push(BlockExtent { offset, len, kind });
                }
            }
            Event::End(tag) if state == 2 && tag.name().as_ref() == "diff" => state = 3,
            Event::End(tag) if state == 3 && tag.name().as_ref() == "superblock" => state = 4,
            Event::Decl(_) if state == 0 => {}
            Event::Comment(_) => {}
            Event::Eof if state == 4 => return Ok(extents),
            _ => return Err(invalid("invalid thin_delta XML structure")),
        }
    }
}

// Opening a staging device is deliberately separate from witness promotion.
fn open_device(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    require_block_device(file)
}

fn require_block_device(file: File) -> io::Result<File> {
    if !file.metadata()?.file_type().is_block_device() {
        return Err(invalid("staging target is not a block device"));
    }
    Ok(file)
}

struct RbdMapping {
    runner: Arc<dyn CommandRunner>,
    connection: Vec<String>,
    device: PathBuf,
}

impl RbdMapping {
    fn unmap(&self) -> io::Result<()> {
        rbd(
            &*self.runner,
            &self.connection,
            &["unmap", self.device.to_str().expect("validated RBD path")],
        )?;
        Ok(())
    }
}

pub struct CephRbdDeltaTarget {
    file: Option<File>,
    mapping: Option<RbdMapping>,
}

impl CephRbdDeltaTarget {
    /// Use an image already mapped exclusively for staging by the caller.
    pub fn open(device: &Path) -> io::Result<Self> {
        let path = rbd_path(
            device
                .to_str()
                .ok_or_else(|| invalid("invalid RBD staging path"))?,
        )?;
        Ok(Self {
            file: Some(open_device(&path)?),
            mapping: None,
        })
    }

    /// Map an isolated destination image and unmap it before witness promotion.
    pub fn map(
        runner: Arc<dyn CommandRunner>,
        config: &CephRbdConfig,
        volume: &VolumeId,
    ) -> io::Result<Self> {
        let (image, connection) = configured_rbd(config, volume)?;
        let device = rbd_path(&rbd(&*runner, &connection, &["map", &image])?)?;
        let mut target = Self {
            file: None,
            mapping: Some(RbdMapping {
                runner,
                connection,
                device: device.clone(),
            }),
        };
        target.file = Some(open_device(&device)?);
        Ok(target)
    }

    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| invalid("RBD staging device closed"))
    }
}

impl Drop for CephRbdDeltaTarget {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Stage into an isolated plain thin LV, or an external-metadata LV whose full
/// size is the guest payload. Active DRBD resources must receive writes through
/// [`BlockDeviceTarget`]. Internal-metadata DRBD backing LVs are unsuitable for
/// raw staging even while offline.
pub struct LvmThinDeltaTarget {
    path: PathBuf,
    file: Option<File>,
}

impl LvmThinDeltaTarget {
    /// Use an isolated, active destination LV.
    pub fn open(vg: &str, lv: &str) -> io::Result<Self> {
        lvm_name(vg)?;
        lvm_name(lv)?;
        let path = PathBuf::from(format!("/dev/{vg}/{lv}"));
        let file = Some(open_device(&path)?);
        Ok(Self { path, file })
    }

    /// Verify the intended pool and activate the staging LV before opening it.
    pub fn activate(
        runner: &dyn CommandRunner,
        vg: &str,
        pool: &str,
        lv: &str,
    ) -> io::Result<Self> {
        for component in [vg, pool, lv] {
            lvm_name(component)?;
        }
        let volume = format!("{vg}/{lv}");
        let pool_answer = command(runner, "lvs", &["--noheadings", "-o", "pool_lv", &volume])?;
        if pool_answer.trim() != pool {
            return Err(invalid("staging LV pool does not match"));
        }
        command(runner, "lvchange", &["-ay", &volume])?;
        Self::open(vg, lv)
    }

    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| invalid("LVM staging device closed"))
    }
}

/// Stage through a provisioned kernel DRBD or RBD device. For DRBD, the caller
/// must hold the destination lease and isolate the active Protocol C primary
/// from guest I/O. The exposed capacity excludes internal metadata.
pub struct BlockDeviceTarget {
    path: PathBuf,
    file: Option<File>,
}

impl BlockDeviceTarget {
    pub fn open(path: &Path) -> io::Result<Self> {
        validate_block_device_path(path)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        Ok(Self {
            path: path.to_owned(),
            file: Some(require_block_device(file)?),
        })
    }

    fn file(&mut self) -> io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| invalid("staging device closed"))
    }
}

macro_rules! device_target {
    ($target:ty, $self:ident, $finish:block $(, $path:ident)?) => {
        impl BlockDeltaTarget for $target {
            $(fn staged_device(&self) -> Option<&Path> { Some(&self.$path) })?
            fn total_bytes(&mut self) -> io::Result<u64> { self.file()?.seek(SeekFrom::End(0)) }
            fn read_exact_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> { self.file()?.read_exact_at(bytes, offset) }
            fn write_all_at(&mut self, offset: u64, bytes: &[u8]) -> io::Result<()> { self.file()?.write_all_at(bytes, offset) }
            fn sync(&mut self) -> io::Result<()> { self.file()?.sync_all() }
            fn zero(&mut self, offset: u64, len: u64) -> io::Result<()> {
                use rustix::{fs::{FallocateFlags, fallocate}, io::Errno};
                let file = self.file()?;
                match fallocate(&*file, FallocateFlags::ZERO_RANGE | FallocateFlags::KEEP_SIZE, offset, len) {
                    Ok(()) => Ok(()),
                    Err(Errno::NOTSUP | Errno::INVAL | Errno::NOSYS) => write_zeros(offset, len, |pos, bytes| file.write_all_at(bytes, pos)),
                    Err(error) => Err(error.into()),
                }
            }
            fn finish(&mut $self) -> io::Result<()> $finish
        }
    };
}
device_target!(CephRbdDeltaTarget, self, {
    self.file = None;
    if let Some(mapping) = &self.mapping {
        mapping.unmap()?;
        self.mapping = None;
    }
    Ok(())
});
device_target!(
    LvmThinDeltaTarget,
    self,
    {
        self.file = None;
        Ok(())
    },
    path
);
device_target!(
    BlockDeviceTarget,
    self,
    {
        self.file = None;
        Ok(())
    },
    path
);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thin_delta_accepts_comments_and_empty_diff() {
        let xml = r#"<!-- begin --><superblock data_block_size="8">
            <!-- no changes --><diff left="1" right="2"/><!-- done -->
            </superblock><!-- end -->"#;
        assert!(parse_thin_delta(xml, 4096, false).unwrap().is_empty());
        let xml = r#"<superblock data_block_size="8"><diff>
            <!-- changed --><different begin="0" length="1"/><!-- done -->
            </diff></superblock>"#;
        assert_eq!(
            parse_thin_delta(xml, 4096, false).unwrap(),
            [BlockExtent {
                offset: 0,
                len: 4096,
                kind: ExtentKind::Data
            }]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drbd_target_uses_the_device_payload_and_releases_the_writer() {
        use rustix::fs::{MemfdFlags, memfd_create};

        for path in ["/dev/vg/lv", "/dev/drbd01", "/dev/drbd1/extra"] {
            assert!(matches!(
                BlockDeviceTarget::open(Path::new(path)),
                Err(error) if error.kind() == io::ErrorKind::InvalidInput
            ));
        }
        let file = File::from(memfd_create("block-device-payload", MemfdFlags::CLOEXEC).unwrap());
        assert!(require_block_device(file.try_clone().unwrap()).is_err());
        file.set_len(8192).unwrap();
        let path = PathBuf::from("/dev/drbd1");
        let mut target = BlockDeviceTarget {
            path: path.clone(),
            file: Some(file),
        };
        assert_eq!(target.staged_device(), Some(path.as_path()));
        assert_eq!(target.total_bytes().unwrap(), 8192);
        target.write_all_at(0, &[73; 8192]).unwrap();
        target.zero(4096, 4096).unwrap();
        target.sync().unwrap();
        let mut bytes = [0; 8192];
        target.read_exact_at(0, &mut bytes).unwrap();
        assert_eq!(&bytes[..4096], &[73; 4096]);
        assert_eq!(&bytes[4096..], &[0; 4096]);
        target.finish().unwrap();
        assert!(target.total_bytes().is_err());
    }
}
