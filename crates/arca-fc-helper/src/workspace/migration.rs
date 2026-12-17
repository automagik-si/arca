//! Privileged host operations for File snapshot transfer over the helper's pipes.
use super::*;
use arca_fc_migrate::{
    hot_snapshot::{self, Firecracker, MEMORY_FILE, Request, STATE_FILE, SourceState},
    transport::{FramedStream, MigrateFrame, MigrationStream},
};
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::os::unix::fs::OpenOptionsExt as _;

type Pipes = FramedStream<tokio::io::Join<tokio::io::Stdin, tokio::io::Stdout>>;

fn pipes() -> Pipes {
    FramedStream::new(tokio::io::join(tokio::io::stdin(), tokio::io::stdout()))
}

fn run<T>(work: impl std::future::Future<Output = Result<T, String>>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(err)?;
    let result = runtime.block_on(work);
    // An incomplete peer request may leave a blocking stdin read pending.
    runtime.shutdown_background();
    result
}

pub(super) fn valid_peer(peer: &str) -> bool {
    peer.len() == 64
        && peer
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn absent(path: &Path) -> Result<bool, String> {
    match path.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(err(error)),
    }
}

fn read_file(path: &Path) -> Result<File, String> {
    let file = File::from(
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(err)?,
    );
    if !file.metadata().map_err(err)?.is_file() {
        return Err("migration requires a regular file".into());
    }
    Ok(file)
}

fn new_file(path: &Path) -> Result<File, String> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(err)
}

fn remove_mark(path: &Path) -> Result<(), String> {
    if !absent(path)? {
        fs::remove_file(path).map_err(err)?;
    }
    File::open(path.parent().expect("mark directory"))
        .and_then(|dir| dir.sync_all())
        .map_err(err)
}

fn check_workspace_jail(jail: &Path) -> Result<(), String> {
    if fs::read_to_string(jail.join("arca-pool")).as_deref().ok() != Some(MARK) {
        return Err("Firecracker jail is not a workspace".into());
    }
    if !jail.join("root").symlink_metadata().map_err(err)?.is_dir() {
        return Err("invalid Firecracker workspace root".into());
    }
    Ok(())
}

pub(super) fn require_unfenced(owner: &DiskOwnership) -> Result<(), String> {
    if !absent(&owner.marker.with_extension("moved"))? {
        return Err("workspace migration has fenced the source disk".into());
    }
    Ok(())
}

struct Fence<'a> {
    settings: &'a Settings,
    owner: &'a DiskOwnership,
    jail_name: &'a str,
}

impl hot_snapshot::SourceFence for Fence<'_> {
    fn fence(&self) -> Result<(), String> {
        write_durable_mark(
            &self.owner.marker.with_extension("moved"),
            "migration activated",
        )
        .map_err(err)
    }

    fn clear_fence(&self) -> Result<(), String> {
        remove_mark(&self.owner.marker.with_extension("moved"))
    }

    fn retire(&self) -> Result<(), String> {
        stop_jail(self.settings, self.jail_name)
    }
}

fn stop_jail(settings: &Settings, jail: &str) -> Result<(), String> {
    end_locked(
        settings,
        Path::new(CGROUPS),
        Path::new(NET_DEVICES),
        IP,
        MARK,
        jail,
    )
}

fn disk_path(settings: &Settings, id: &str) -> PathBuf {
    local::directory(settings).join(format!("ws-{id}.img"))
}

fn current_address(jail: &Path) -> Result<Ipv4Addr, String> {
    fs::read_to_string(network_path(jail))
        .map_err(err)?
        .split_whitespace()
        .last()
        .ok_or("workspace is missing an address")?
        .parse()
        .map_err(err)
}

async fn send_running(
    settings: &Settings,
    id: &str,
    precopy: bool,
    stream: &mut Pipes,
) -> Result<hot_snapshot::Outcome, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    if owner.owner()?.is_some() || !local::private_dir(&local::directory(settings))? {
        return Err("migration requires a local writable workspace disk".into());
    }
    let jail_name = name(id);
    let jail = settings.jail(&jail_name);
    let _jail_lock = lock_jail(&jail)?.ok_or("workspace jail does not exist")?;
    check_workspace_jail(&jail)?;
    let root = jail.join("root");
    let disk = read_file(&disk_path(settings, id))?;
    disk.try_lock().map_err(err)?;
    raw_image::validate(&disk).map_err(err)?;
    let metadata = disk.metadata().map_err(err)?;
    let writable_root = read_file(&root.join(ROOT_DISK))?;
    let same_disk = |file: &File| {
        file.metadata().is_ok_and(|attached| {
            attached.ino() == metadata.ino() && attached.dev() == metadata.dev()
        })
    };
    let rootfs_sha256 = if same_disk(&writable_root) {
        if !absent(&root.join(DATA_DISK))? {
            return Err("unsupported extra data disk on imported workspace".into());
        }
        None
    } else {
        if !same_disk(&read_file(&root.join(DATA_DISK))?)
            || writable_root.metadata().map_err(err)?.mode() & 0o222 != 0
        {
            return Err("workspace disk does not match its local writable backing file".into());
        }
        Some(hot_snapshot::sha256(&writable_root).await?)
    };

    let vm = Firecracker {
        root,
        network_overrides: Vec::new(),
    };
    let fence = Fence {
        settings,
        owner: &owner,
        jail_name: &jail_name,
    };
    Ok(hot_snapshot::send_snapshot(
        stream,
        hot_snapshot::Source {
            vm: &vm,
            disk: &disk,
            workspace: id,
            guest_address: Some(current_address(&jail)?),
            rootfs_sha256,
            precopy,
            fence: &fence,
        },
    )
    .await)
}

pub(super) fn send(settings: &Settings, id: &str, precopy: bool) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        let result = send_running(settings, id, precopy, &mut stream)
            .await
            .unwrap_or_else(|cause| {
                Err(hot_snapshot::Failure {
                    cause,
                    source_state: SourceState::Unknown,
                })
            });
        stream
            .send(MigrateFrame::HotResult { result })
            .await
            .map_err(err)?;
        Ok(String::new())
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    peer: String,
    network: WorkspaceNetwork,
    rootfs: Option<String>,
}

pub(super) fn prepare(
    settings: &Settings,
    id: &str,
    peer: &str,
    net: &WorkspaceNetwork,
    rootfs: Option<&str>,
) -> Result<String, String> {
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    owner.require_local(id)?;
    local::refuse_existing(settings, id)?;
    if !absent(&settings.jail(&name(id)))? {
        return Err("destination workspace jail already exists".into());
    }
    if let Some(rootfs) = rootfs {
        read_file(&settings.images.join(file_ok(rootfs)?))?;
    }
    let admission = Admission {
        peer: peer.into(),
        network: net.clone(),
        rootfs: rootfs.map(str::to_owned),
    };
    write_durable_mark(
        &owner.marker.with_extension("incoming"),
        &serde_json::to_string(&admission).map_err(err)?,
    )
    .map_err(err)?;
    Ok(String::new())
}

struct Incoming<'a> {
    settings: &'a Settings,
    id: &'a str,
    owner: &'a DiskOwnership,
    admission: Admission,
    vm: Firecracker,
    disk: &'a File,
    disk_stage: &'a Path,
    published: bool,
    memory_mib: u64,
}

impl hot_snapshot::Target for Incoming<'_> {
    fn prepare(&mut self) -> Result<(), String> {
        raw_image::validate(self.disk).map_err(err)?;
        let net = &self.admission.network;
        let uid = workspace_uid(self.settings.uid_base, net.address);
        let root = &self.vm.root;
        let disk = disk_path(self.settings, self.id);
        fs::hard_link(self.disk_stage, &disk).map_err(err)?;
        self.published = true;
        fs::remove_file(self.disk_stage).map_err(err)?;
        File::open(local::directory(self.settings))
            .and_then(|dir| dir.sync_all())
            .map_err(err)?;
        chown(&disk, uid, self.settings.gid)?;
        let drive = if self.admission.rootfs.is_some() {
            DATA_DISK
        } else {
            ROOT_DISK
        };
        fs::hard_link(&disk, root.join(drive)).map_err(err)?;
        for path in [MEMORY_FILE, STATE_FILE] {
            chown(&root.join(path), uid, self.settings.gid)?;
        }
        launch_with_console(
            self.settings,
            root,
            self.id,
            net,
            uid,
            Some(self.memory_mib),
        )?;
        arca_fc_api::wait_socket(&root.join(API_SOCKET), Duration::from_secs(10)).map_err(err)?;
        // One authorization covers one attempt that reaches the activation boundary.
        remove_mark(&self.owner.marker.with_extension("incoming"))
    }

    fn vm(&self) -> &Firecracker {
        &self.vm
    }

    fn abort(&mut self) -> Result<(), String> {
        stop_jail(self.settings, &name(self.id))?;
        if self.published {
            remove_mark(&disk_path(self.settings, self.id))?;
            self.published = false;
        }
        Ok(())
    }
}

async fn accept(
    settings: &Settings,
    id: &str,
    peer: &str,
    stream: &mut Pipes,
) -> Result<(), String> {
    let request = tokio::time::timeout(Duration::from_secs(10), stream.recv())
        .await
        .map_err(err)?
        .map_err(err)?;
    let MigrateFrame::HotStart { request } = request else {
        return Err("missing hot migration request".into());
    };
    let owner = DiskOwnership::lock_with(settings, id, true)?;
    require_unfenced(&owner)?;
    let admission: Admission = serde_json::from_slice(
        &fs::read(owner.marker.with_extension("incoming"))
            .map_err(|_| "workspace has no local migration authorization")?,
    )
    .map_err(err)?;
    if request.workspace != id
        || peer != admission.peer
        || request.guest_address != Some(admission.network.address)
    {
        return Err(
            "migration request differs from authorized workspace, peer or guest address".into(),
        );
    }
    owner.require_local(id)?;
    local::refuse_existing(settings, id)?;
    let jail_name = name(id);
    if !absent(&cgroup(Path::new(CGROUPS), &jail_name))? {
        return Err("destination Firecracker cgroup still exists".into());
    }
    local::ensure_directory(settings)?;
    let disk_stage = local::directory(settings).join(format!(".ws-{id}.hot"));
    let staged = new_file(&disk_stage)?;
    let result = receive_into_jail(
        settings,
        id,
        &owner,
        admission,
        &request,
        (&staged, &disk_stage),
        stream,
    )
    .await;
    match fs::remove_file(&disk_stage) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => eprintln!("arca-fc-helper: removing migration stage: {error}"),
    }
    result
}

async fn receive_into_jail(
    settings: &Settings,
    id: &str,
    owner: &DiskOwnership,
    admission: Admission,
    request: &Request,
    (disk, disk_stage): (&File, &Path),
    stream: &mut Pipes,
) -> Result<(), String> {
    let jail_name = name(id);
    let (root, _lock) = new_jail(settings, MARK, &jail_name)?;
    let setup = async {
        let rootfs = match &admission.rootfs {
            Some(image) => {
                snapshot::link_read_only(
                    &settings.images.join(file_ok(image)?),
                    &root.join(ROOT_DISK),
                )?;
                Some(hot_snapshot::sha256(&read_file(&root.join(ROOT_DISK))?).await?)
            }
            None => None,
        };
        if rootfs != request.rootfs_sha256 {
            return Err("destination rootfs SHA-256 differs from source".into());
        }
        Ok((
            new_file(&root.join(MEMORY_FILE))?,
            new_file(&root.join(STATE_FILE))?,
        ))
    }
    .await;
    let (memory, state) = match setup {
        Ok(files) => files,
        Err(cause) => {
            return Err(match stop_jail(settings, &jail_name) {
                Ok(()) => cause,
                Err(error) => format!("{cause}; cleaning destination jail: {error}"),
            });
        }
    };

    let vm = Firecracker {
        root,
        network_overrides: vec![("eth0".into(), workspace_tap(id))],
    };
    let mut target = Incoming {
        settings,
        id,
        owner,
        admission,
        vm,
        disk,
        disk_stage,
        published: false,
        memory_mib: request.memory_mib,
    };
    let result = hot_snapshot::receive_snapshot(
        stream,
        request,
        hot_snapshot::Staging {
            disk,
            memory: &memory,
            state: &state,
        },
        &mut target,
    )
    .await;
    if result.is_ok() {
        // Firecracker holds the mapped File memory open independently of the name.
        for path in [MEMORY_FILE, STATE_FILE] {
            if let Err(error) = fs::remove_file(target.vm.root.join(path)) {
                eprintln!("arca-fc-helper: removing verified snapshot stage: {error}");
            }
        }
    }
    // The engine already sent the terminal reply and performed any safe cleanup.
    if let Err(error) = result {
        eprintln!("arca-fc-helper: hot receive: {error}");
    }
    Ok(())
}

pub(super) fn receive(settings: &Settings, id: &str, peer: &str) -> Result<String, String> {
    run(async {
        let mut stream = pipes();
        if let Err(message) = accept(settings, id, peer, &mut stream).await {
            let reply = MigrateFrame::Failed {
                message: message.chars().take(512).collect(),
                target_stopped: false,
            };
            tokio::time::timeout(Duration::from_secs(10), stream.send(reply))
                .await
                .map_err(err)?
                .map_err(err)?;
        }
        Ok(String::new())
    })
}
