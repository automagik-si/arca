use super::{EXPORT_ALPN, accepted, dial, raw_image};
use rustix::fs::{self, AtFlags, CWD, Mode, OFlags};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

struct Stage {
    dir: File,
    output: OsString,
    part: OsString,
    file: File,
    existing: bool,
}

impl Stage {
    fn open(path: &Path, resume: bool) -> io::Result<Self> {
        let output = path
            .file_name()
            .ok_or_else(|| io::Error::other("output needs a file name"))?
            .to_owned();
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = File::from(fs::open(
            parent.unwrap_or(Path::new(".")),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        match fs::statat(&dir, &output, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "output already exists",
                ));
            }
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }

        let mut part = output.clone();
        part.push(".part");
        let mode = Mode::RUSR | Mode::WUSR;
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let (file, existing) =
            match fs::openat(&dir, &part, flags | OFlags::CREATE | OFlags::EXCL, mode) {
                Ok(fd) => (File::from(fd), false),
                Err(rustix::io::Errno::EXIST) if resume => (
                    File::from(fs::openat(&dir, &part, flags, Mode::empty())?),
                    true,
                ),
                Err(error) => return Err(error.into()),
            };
        file.try_lock()
            .map_err(|error| io::Error::other(format!("pull staging lock: {error}")))?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.uid() != rustix::process::geteuid().as_raw()
            || (existing && meta.mode() & 0o7777 != 0o600)
        {
            return Err(io::Error::other("unsafe pull staging file"));
        }
        let stage = Self {
            dir,
            output,
            part,
            file,
            existing,
        };
        if !existing && let Err(error) = fs::fchmod(&stage.file, mode) {
            stage.unstage()?;
            return Err(error.into());
        }
        Ok(stage)
    }

    fn publish(&self) -> io::Result<()> {
        self.file.sync_all()?;
        // Link the verified inode even if another process has replaced the staging path.
        fs::linkat(
            CWD,
            format!("/proc/self/fd/{}", self.file.as_raw_fd()),
            &self.dir,
            &self.output,
            AtFlags::SYMLINK_FOLLOW,
        )?;
        Ok(())
    }

    fn unstage(&self) -> io::Result<()> {
        let meta = self.file.metadata()?;
        match fs::statat(&self.dir, &self.part, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) if named.st_dev == meta.dev() && named.st_ino == meta.ino() => {
                fs::unlinkat(&self.dir, &self.part, AtFlags::empty())?;
            }
            Ok(_) | Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        self.dir.sync_all()
    }
}

pub(super) fn pull(
    state: &Path,
    peer: &str,
    id: &str,
    output: &Path,
    resume: bool,
) -> io::Result<Value> {
    let mut stage = Stage::open(output, resume)?;
    // Preserve an existing prefix until the remote helper has admitted it.
    let mut keep = stage.existing;
    let result = download(state, peer, id, &mut stage, &mut keep).and_then(|receipt| {
        stage.publish()?;
        Ok(receipt)
    });
    if resume && keep {
        stage.file.sync_all()?;
        stage.dir.sync_all()?;
    } else {
        stage.unstage()?;
    }
    result
}

fn download(
    state: &Path,
    peer: &str,
    id: &str,
    stage: &mut Stage,
    keep: &mut bool,
) -> io::Result<Value> {
    let file = &mut stage.file;
    let offset = file.metadata()?.len();
    if offset > raw_image::MAX_BYTES {
        return Err(io::Error::other("pull staging file is too large"));
    }
    let mut hash = Sha256::new();
    if raw_image::hash_prefix(&mut (&mut *file).take(offset + 1), &mut hash)? != offset {
        return Err(io::Error::other("pull staging file size changed"));
    }
    let request = raw_image::ExportRequest {
        id: id.into(),
        offset,
        prefix_sha256: (offset > 0).then(|| hex::encode(hash.clone().finalize())),
    };
    let (mut socket, mut read) = dial(state, peer, EXPORT_ALPN)?;
    raw_image::write_frame(&mut socket, &request)?;
    socket.shutdown(Shutdown::Write)?;

    let admission = accepted(raw_image::read_frame(&mut read)?)?;
    let bytes = admission["bytes"]
        .as_u64()
        .filter(|bytes| (2048..=raw_image::MAX_BYTES).contains(bytes) && *bytes >= offset)
        .filter(|_| admission["id"] == id && admission["offset"] == offset)
        .ok_or_else(|| io::Error::other("invalid export admission"))?;
    *keep = false;
    read.get_ref()
        .set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut total = offset;
    let mut buffer = vec![0; raw_image::CHUNK];
    while total < bytes {
        let chunk = &mut buffer[..(bytes - total).min(raw_image::CHUNK as u64) as usize];
        let n = match read.read(chunk) {
            Ok(0) => {
                *keep = true;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete export",
                ));
            }
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                *keep = true;
                return Err(error);
            }
        };
        file.write_all(&chunk[..n])?;
        hash.update(&chunk[..n]);
        total += n as u64;
    }

    let receipt = match raw_image::read_frame(&mut read) {
        Ok(value) => accepted(value)?,
        Err(error) => {
            *keep = matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
            );
            return Err(error);
        }
    };
    if receipt["id"] != id || receipt["bytes"] != bytes {
        return Err(io::Error::other("invalid export receipt"));
    }
    if receipt["sha256"] != hex::encode(hash.finalize()) {
        return Err(io::Error::other("export checksum mismatch"));
    }
    if read.read(&mut [0])? != 0 || raw_image::validate(file)? != bytes {
        return Err(io::Error::other("invalid export size"));
    }
    Ok(receipt)
}
