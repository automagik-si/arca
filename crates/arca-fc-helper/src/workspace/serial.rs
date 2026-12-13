//! The console writer inherits only a pipe and two private file descriptors.
//! Its lifetime follows the jail's stdout, including when the node daemon restarts.
use super::*;
use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::process::{Command as Process, Stdio};

const CAP: usize = 256 * 1024;

fn files(settings: &Settings, id: &str, create: bool) -> io::Result<(File, File)> {
    let dir = raw_image::directory(&settings.store, ".workspace-data")?;
    let open = |suffix| -> io::Result<File> {
        let name = format!("{id}.{suffix}");
        if create {
            // A surviving writer holds the old inode, never the new boot's console.
            match unlinkat(&dir, &name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => (),
                Err(e) => return Err(e.into()),
            }
        }
        let flags = if create {
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        Ok(openat(
            &dir,
            name,
            flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?
        .into())
    };
    Ok((open("console")?, open("cursor")?))
}

pub(crate) fn output(settings: &Settings, id: &str, uid: u32) -> Result<Stdio, String> {
    let run = || -> io::Result<Stdio> {
        let (log, cursor) = files(settings, id, true)?;
        cursor.write_all_at(&0u64.to_le_bytes(), 0)?;
        let (input, output) = UnixStream::pair()?;
        let fd = |s: UnixStream| Stdio::from(std::os::fd::OwnedFd::from(s));
        // The jailer and the capture process both outlive this short-lived helper.
        let _child = Process::new(std::env::current_exe()?)
            .arg("capture-console")
            .stdin(fd(input))
            .stdout(log)
            .stderr(cursor)
            .gid(settings.gid)
            .uid(uid)
            .process_group(0)
            .spawn()?;
        Ok(fd(output))
    };
    run().map_err(|e| e.to_string())
}

pub fn capture() -> io::Result<()> {
    let log = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    let cursor = File::from(io::stderr().as_fd().try_clone_to_owned()?);
    drain(io::stdin().lock(), &log, &cursor)
}

fn drain(mut input: impl Read, log: &File, cursor: &File) -> io::Result<()> {
    let mut pos = 0;
    let mut buf = [0u8; 16384];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        log.lock()?;
        let written = (|| {
            let first = n.min(CAP - pos);
            log.write_all_at(&buf[..first], pos as u64)?;
            if first < n {
                log.write_all_at(&buf[first..n], 0)?;
            }
            pos = (pos + n) % CAP;
            cursor.write_all_at(&(pos as u64).to_le_bytes(), 0)
        })();
        written.and(log.unlock())?;
    }
}

fn tail(log: &File, cursor: &File) -> io::Result<String> {
    log.lock_shared()?;
    let _lock = FileLock(log);
    let len = log.metadata()?.len().min(CAP as u64) as usize;
    let mut data = vec![0; len];
    log.read_exact_at(&mut data, 0)?;
    if len == CAP {
        let mut pos = [0; 8];
        cursor.read_exact_at(&mut pos, 0)?;
        data.rotate_left((u64::from_le_bytes(pos) % CAP as u64) as usize);
    }
    Ok(String::from_utf8_lossy(&data).into_owned())
}

pub(super) fn read(settings: &Settings, id: &str) -> Result<String, String> {
    match files(settings, id, false) {
        Ok((log, cursor)) => tail(&log, &cursor).map_err(|e| e.to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn remove(settings: &Settings, id: &str) -> Result<(), String> {
    // A workspace that has never opened a console may have no storage directory.
    let path = settings.store.join(".workspace-data");
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let dir = crate::workload::open_volume_dir(&path)?;
    for suffix in ["console", "cursor"] {
        match unlinkat(&dir, format!("{id}.{suffix}"), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    dir.sync_all().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_noisy_console_retains_exactly_the_latest_256_kib() {
        let dir = std::env::temp_dir().join(format!("arca-console-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("log");
        let log = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let cursor = File::create_new(dir.join("cursor")).unwrap();
        let bytes: Vec<_> = (0..CAP * 3 + 103).map(|i| b'A' + (i % 23) as u8).collect();
        drain(&bytes[..], &log, &cursor).unwrap();
        assert_eq!(log.metadata().unwrap().len(), CAP as u64);
        assert_eq!(
            tail(
                &File::open(path).unwrap(),
                &File::open(dir.join("cursor")).unwrap()
            )
            .unwrap()
            .as_bytes(),
            &bytes[bytes.len() - CAP..]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
