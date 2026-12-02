use super::*;
use std::os::unix::fs::FileTypeExt as _;

const MIN_BYTES: u64 = 20 << 30;
const IMPORT_META: &str = "arca.workspace-import";

pub(super) fn source_name(source: &str) -> Result<String, String> {
    if !source.starts_with("virtual-machine_") || !source.ends_with(".block") {
        return Err("expected an Incus VM root block image name".into());
    }
    file_ok(source)
}

fn admin_args<'a>(verb: &'a [&'a str], source: &'a str) -> Vec<&'a str> {
    let mut args = verb.to_vec();
    args.extend(["--pool", POOL, "--id", "admin", source]);
    args
}

fn finish<T>(result: Result<T, String>, cleanup: Result<(), String>) -> Result<T, String> {
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(format!("{error}; cleanup: {cleanup}")),
    }
}

fn json_value(output: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(output).map_err(|error| error.to_string())
}

fn source_root(mapped: &str) -> Result<String, String> {
    sh("udevadm", &["settle", "--timeout=30"])?;
    let output = capture(
        "lsblk",
        &[
            "--json",
            "--paths",
            "--tree",
            "--output",
            "PATH,PTTYPE,TYPE,FSTYPE",
            "--",
            mapped,
        ],
    )?;
    let root = json_value(&output)?;
    let disk = &root["blockdevices"][0];
    if disk["path"] != mapped || disk["pttype"] != "gpt" {
        return Err("the source disk has no GPT partition table".into());
    }
    let root_path = format!("{mapped}p2");
    let partition = disk["children"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|part| {
            part["type"] == "part" && part["fstype"] == "ext4" && part["path"] == root_path
        })
        .and_then(|part| part["path"].as_str())
        .ok_or("the source disk has no ext4 root on partition 2")?;
    Ok(partition.to_owned())
}

fn device_size(device: &str) -> Result<u64, String> {
    if !fs::metadata(device)
        .map_err(|error| error.to_string())?
        .file_type()
        .is_block_device()
    {
        return Err("expected a mapped RBD block device".into());
    }
    capture("blockdev", &["--getsize64", device])?
        .trim()
        .parse::<u64>()
        .map_err(|error| error.to_string())
}

fn with_mount(
    device: &str,
    path: &str,
    options: &str,
    copy: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    fs::create_dir(path).map_err(|error| error.to_string())?;
    let result = sh("mount", &["-t", "ext4", "-o", options, "--", device, path])
        .and_then(|()| finish(copy(), sh("umount", &["--", path])));
    finish(
        result,
        fs::remove_dir(path).map_err(|error| error.to_string()),
    )
}

fn copy_trees(source: &str, dest: &str) -> Result<(), String> {
    let root = fs::canonicalize(source).map_err(|error| error.to_string())?;
    for (from, to) in [("data", "automagik"), ("gate", "gate")] {
        let from = root.join("var/lib/automagik-workspace").join(from);
        if !from.is_dir() || fs::canonicalize(&from).map_err(|error| error.to_string())? != from {
            return Err(
                "workspace source state is missing or redirects outside its directory".into(),
            );
        }
        sh(
            "rsync",
            &[
                "-aHAXS",
                "--numeric-ids",
                "--filter=-x security.selinux",
                "--",
                &format!("{}/", from.display()),
                &format!("{dest}/{to}/"),
            ],
        )?;
    }
    let keys = Path::new(dest).join("caller-keys");
    fs::create_dir(&keys).map_err(|error| error.to_string())?;
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))
        .map_err(|error| error.to_string())?;
    chown(&keys, 1000, 1000)
}

fn copy_disk(settings: &Settings, source: &str, dest: &str) -> Result<(), String> {
    let root = source_root(source)?;
    let size = device_size(source)?.max(MIN_BYTES);
    let size_arg = format!("{size}B");
    let mut args = rbd_args("create", dest).to_vec();
    args.extend(["--size", &size_arg, "--image-feature", "layering"]);
    sh("rbd", &args)?;

    let result = (|| {
        let dest_device = capture("rbd", &rbd_args("map", dest))?;
        let dest_device = dest_device.trim();
        let copied = (|| {
            if device_size(dest_device)? != size {
                return Err("the destination disk is the wrong size".into());
            }
            sh("mkfs.ext4", &["-q", dest_device])?;
            let template = settings.jails.join("workspace-import.XXXXXXXX");
            let work = capture("mktemp", &["-d", "--", &template.to_string_lossy()])?;
            let work = work.trim_end();
            let src_dir = format!("{work}/source");
            let dst_dir = format!("{work}/destination");
            let copied = with_mount(&root, &src_dir, "ro,noload,nodev,nosuid,noexec", || {
                with_mount(dest_device, &dst_dir, "nodev,nosuid,noexec", || {
                    copy_trees(&src_dir, &dst_dir)
                })
            });
            finish(
                copied,
                fs::remove_dir(work).map_err(|error| error.to_string()),
            )
        })();
        finish(copied, sh("rbd", &rbd_args("unmap", dest_device)))
    })();
    if result.is_err() && mapped(dest).is_ok_and(|device| device.is_none()) {
        return finish(result, sh("rbd", &rbd_args("rm", dest)));
    }
    result
}

pub(super) fn copy(
    settings: &Settings,
    id: &str,
    source: &str,
    ticket: &str,
) -> Result<(), String> {
    // The service user can sudo the regular helper but cannot use the host's Ceph identity.
    if !rustix::process::geteuid().is_root()
        || std::env::var_os("SUDO_UID").is_some_and(|uid| uid != "0")
    {
        return Err("the workspace copy must be run by the host root operator".into());
    }

    let mut status = admin_args(&["status"], source);
    status.extend(["--format", "json"]);
    let status = json_value(&capture("rbd", &status)?)?;
    if !status["watchers"].as_array().is_some_and(Vec::is_empty) {
        return Err("the source disk has watchers or its watcher state is unknown".into());
    }
    let snapshot = format!("{source}@arca-import-{ticket}");
    let image = format!("ws-{id}");
    sh("rbd", &admin_args(&["snap", "create"], &snapshot))?;
    let copied = (|| {
        let mut args = admin_args(&["map"], &snapshot);
        args.push("--read-only");
        let src_device = capture("rbd", &args)?;
        let src_device = src_device.trim();
        finish(
            copy_disk(settings, src_device, &image),
            sh("rbd", &admin_args(&["unmap"], src_device)),
        )
    })();
    finish(copied, sh("rbd", &admin_args(&["snap", "rm"], &snapshot)))?;
    let mut args = rbd_args("image-meta", &image).to_vec();
    args.insert(1, "set");
    args.extend([IMPORT_META, &snapshot]);
    sh("rbd", &args)
}

pub(super) fn ready(id: &str) -> Result<String, String> {
    let image = format!("ws-{id}");
    let mut args = rbd_args("image-meta", &image).to_vec();
    args.insert(1, "get");
    args.push(IMPORT_META);
    capture("rbd", &args)
}
