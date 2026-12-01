//! The host's krbd mappings, read whole and reconciled: the rbd bus's list of mappings against the kernel's list of
//! `rbd<N>` disks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::WsHost;
use super::names::{in_family, map_tokens, rbd_number};

/// How many times a view that changed while it was read is read again before it is an error.
const READS: usize = 3;

/// One krbd mapping as the kernel lists it. Its option string is kept only as the map tokens it carries (it may hold a
/// key) and is never printed.
pub struct Mapping {
    pub id: u32,
    pub pool: String,
    pub namespace: String,
    pub image: String,
    pub image_id: String,
    pub snap: String,
    pub diskseq: u64,
    pub ro: bool,
    tokens: Vec<String>,
}

impl std::fmt::Debug for Mapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mapping")
            .field("id", &self.id)
            .field("pool", &self.pool)
            .field("namespace", &self.namespace)
            .field("image", &self.image)
            .field("image_id", &self.image_id)
            .field("snap", &self.snap)
            .field("diskseq", &self.diskseq)
            .field("ro", &self.ro)
            .field("tokens", &self.tokens.len())
            .finish()
    }
}

impl Mapping {
    /// Whether the mapping was made with map token `token`.
    pub fn holds(&self, token: &str) -> bool {
        self.tokens.iter().any(|held| held == token)
    }

    /// A mapping of workspace `svc`'s volume: in the workspace pool's default namespace, of an image in the service's
    /// family (any project, any incarnation, any snapshot, any mode), or with image id `image_id`.
    pub fn of_workspace(&self, svc: &str, image_id: Option<&str>) -> bool {
        self.pool == super::WS_POOL
            && self.namespace.is_empty()
            && (in_family(svc, &self.image) || image_id.is_some_and(|id| id == self.image_id))
    }
}

/// The `rbd<N>` disks in the block view `blocks`, read whole.
fn rbd_disks(blocks: &Path) -> Result<BTreeSet<u32>, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", blocks.display());
    let mut disks = BTreeSet::new();
    for entry in fs::read_dir(blocks).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        if let Some(number) = name.to_str().and_then(rbd_number) {
            disks.insert(number);
        }
    }
    Ok(disks)
}

/// Whether the missing device list means krbd is not loaded, shown positively: krbd's bus folder (which krbd makes when
/// it loads and keeps while it is loaded) is not among the buses, the bus folder lists other buses, and the block view
/// has no `rbd<N>` disk. Anything else is a view that cannot be trusted: an error.
fn krbd_unloaded(host: &WsHost<'_>, disks: &BTreeSet<u32>) -> Result<(), String> {
    let devices = &host.devices;
    let untrusted = |why: String| {
        format!(
            "{} is missing and {why}: the mappings cannot be listed",
            devices.display()
        )
    };
    let krbd = devices.parent().unwrap_or(devices);
    let buses = krbd.parent().unwrap_or(krbd);
    match fs::symlink_metadata(krbd) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => return Err(untrusted(format!("{} is there", krbd.display()))),
        Err(error) => return Err(untrusted(format!("{}: {error}", krbd.display()))),
    }
    let listed = fs::read_dir(buses)
        .and_then(|entries| entries.collect::<Result<Vec<_>, _>>())
        .map_err(|error| untrusted(format!("{}: {error}", buses.display())))?;
    if listed.is_empty() {
        return Err(untrusted(format!("{} lists no bus", buses.display())));
    }
    if let Some(disk) = disks.first() {
        return Err(untrusted(format!(
            "{} lists rbd{disk}",
            host.blocks.display()
        )));
    }
    Ok(())
}

/// What one read found: the mappings, or why the view was not the same throughout.
enum Read {
    Whole(Vec<Mapping>),
    Changed(String),
}

/// Mapping `id`, or `None` when a file of it is missing (on the bus or in the block view: added or removed while it was
/// read, or a view that lacks it, which reads again and then fails). Any other failure to read it is an error.
fn read_mapping(host: &WsHost<'_>, id: u32) -> Result<Option<Mapping>, String> {
    let folder = host.devices.join(id.to_string());
    let block = host.blocks.join(format!("rbd{id}"));
    let read = |path: PathBuf| {
        fs::read_to_string(&path)
            .map(|text| text.trim_end_matches('\n').to_string())
            .map_err(|error| (error, path))
    };
    let fields = (|| {
        // A kernel without RBD namespaces lists none: the default one, which counts as the workspace pool's.
        let namespace = match read(folder.join("pool_ns")) {
            Err((error, _)) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            other => other?,
        };
        Ok::<_, (std::io::Error, PathBuf)>((
            read(folder.join("pool"))?,
            namespace,
            read(folder.join("name"))?,
            read(folder.join("image_id"))?,
            read(folder.join("current_snap"))?,
            read(folder.join("config_info"))?,
            read(block.join("diskseq"))?,
            read(block.join("ro"))?,
        ))
    })();
    let (pool, namespace, image, image_id, snap, config, diskseq, ro) = match fields {
        Ok(fields) => fields,
        Err((error, _)) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err((error, path)) => return Err(format!("{}: {error}", path.display())),
    };
    Ok(Some(Mapping {
        id,
        pool,
        namespace,
        image,
        image_id,
        snap,
        diskseq: diskseq
            .trim()
            .parse()
            .map_err(|_| format!("rbd{id}: its disk sequence number is not a number"))?,
        ro: match ro.trim() {
            "0" => false,
            "1" => true,
            _ => return Err(format!("rbd{id}: its read-only flag is not 0 or 1")),
        },
        tokens: map_tokens(&config),
    }))
}

/// One read of the whole view: the block view's `rbd<N>` disks, the bus's mappings each read whole, the block view
/// again. The same disks throughout, and the same numbers on the bus, or the view changed.
fn read_once(host: &WsHost<'_>) -> Result<Read, String> {
    let devices = &host.devices;
    let disks = rbd_disks(&host.blocks)?;
    let entries = match fs::read_dir(devices) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return krbd_unloaded(host, &disks).map(|()| Read::Whole(Vec::new()));
        }
        Err(error) => return Err(format!("{}: {error}", devices.display())),
    };
    let mut ids = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", devices.display()))?;
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| format!("{}: {name:?} is not a mapping's number", devices.display()))?;
        ids.insert(id);
    }
    let mut found = Vec::new();
    for &id in &ids {
        match read_mapping(host, id)? {
            Some(mapping) => found.push(mapping),
            None => {
                return Ok(Read::Changed(format!(
                    "mapping {id} is not whole on the bus and in the block view"
                )));
            }
        }
    }
    let again = rbd_disks(&host.blocks)?;
    if again != disks {
        return Ok(Read::Changed(format!(
            "{} listed {disks:?}, then {again:?}",
            host.blocks.display()
        )));
    }
    if ids != disks {
        return Ok(Read::Changed(format!(
            "{} lists mappings {ids:?}, {} lists rbd disks {disks:?}",
            devices.display(),
            host.blocks.display()
        )));
    }
    Ok(Read::Whole(found))
}

/// Every krbd mapping of the host, read whole and reconciled with the block view, or an error: an inventory that cannot
/// be read whole, or whose two views disagree or keep changing, proves nothing. No device list is no mapping only when
/// krbd is shown not loaded.
pub fn inventory(host: &WsHost<'_>) -> Result<Vec<Mapping>, String> {
    let mut why = String::new();
    for _ in 0..READS {
        match read_once(host)? {
            Read::Whole(found) => return Ok(found),
            Read::Changed(changed) => why = changed,
        }
    }
    Err(format!(
        "the host's mappings cannot be read whole ({why}): nothing is proven"
    ))
}
