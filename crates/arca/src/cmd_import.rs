//! Operator entry point for arca.import/v1. Only this module chooses native actions.
use crate::{Failure, Flags, parse_flags};
use arca_import::{
    self as wire, Evidence, ImportPlan, Inventory, Options, Receipt, SavedPlan,
    discovery::{self, Verified},
    invalid,
    rpc::{SILENCE, Session},
    staging,
};
use arca_import_normalize::{Identity, OfflineImage, normalize};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs::{self, DirBuilder, File},
    io::{self, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// Arca cannot see whether a source still writes, so it says this at every step.
const STOP: &str = "Before the last copy, stop every service on the source that writes data, such as databases and applications. For Docker, run `systemctl stop docker.socket docker containerd` there; if live-restore is on, stop the containers first. A copy over SSH needs the machine and its SSH server running.";

fn failed(e: io::Error) -> Failure {
    Failure::Runtime(e.to_string())
}
fn home_dir(var: &str, fallback: &str) -> io::Result<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(fallback)))
        .ok_or_else(|| invalid("missing user directory"))
}
struct Scratch(PathBuf);
impl Scratch {
    fn new(parent: &Path) -> io::Result<Self> {
        let nonce = getrandom::u64().map_err(|_| invalid("randomness unavailable"))?;
        let path = parent.join(format!("work-{nonce:016x}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn read<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let mut buf = vec![];
    File::open(path)?
        .take(wire::FRAME as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > wire::FRAME {
        return Err(invalid("saved document too large"));
    }
    serde_json::from_slice(&buf).map_err(|_| invalid("invalid saved import document"))
}
fn save(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let scratch = Scratch::new(parent)?;
    let tmp = scratch.0.join("record");
    let mut f = staging::private_file(&tmp, true)?;
    serde_json::to_writer_pretty(&mut f, value)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    // Publish a complete document without replacing a previously approved plan or receipt.
    fs::hard_link(&tmp, path)?;
    File::open(parent)?.sync_all()
}
fn source_ref(source: &str) -> io::Result<String> {
    // Only a descriptor path or opaque identifier goes into the saved plan.
    if Path::new(source).is_file() {
        return Path::new(source)
            .canonicalize()?
            .into_os_string()
            .into_string()
            .map_err(|_| invalid("source path is not UTF-8"));
    }
    if wire::id_ok(source) {
        return Ok(source.to_owned());
    }
    Err(invalid(
        "expected a local descriptor path or source identifier",
    ))
}
async fn inspect(session: &mut Session, source: &str) -> io::Result<Inventory> {
    let i: Inventory = session.call("inspect", json!({"sourceRef":source})).await?;
    if !wire::digest_ok(&i.source_fingerprint) {
        return Err(invalid("invalid source fingerprint"));
    }
    Ok(i)
}
async fn plan(session: &mut Session, i: &Inventory, options: &Options) -> io::Result<ImportPlan> {
    let p: ImportPlan = session
        .call("plan", json!({"inventory":i,"options":options}))
        .await?;
    if p.source_fingerprint != i.source_fingerprint || i.arch != "x86_64" {
        return Err(invalid("source fingerprint or architecture mismatch"));
    }
    p.validate()?;
    Ok(p)
}
pub(crate) fn command(args: &[String]) -> Result<Option<Value>, Failure> {
    let (action, rest) = args
        .split_first()
        .ok_or_else(|| Failure::Usage("expected import plugins, inspect, plan or apply".into()))?;
    let f = match action.as_str() {
        "plugins" => parse_flags(rest, &["plugin-dir"], &[])?,
        "inspect" => parse_flags(rest, &["plugin-dir", "plugin", "source"], &[])?,
        "plan" => parse_flags(
            rest,
            &["plugin-dir", "plugin", "source", "out"],
            &["rehearsal"],
        )?,
        "apply" => parse_flags(
            rest,
            &[
                "plugin-dir",
                "plan",
                "max-silence",
                "peer",
                "tenant",
                "token-file",
                "config",
            ],
            &["dry-run", "resume", "rehearsal", "source-fenced"],
        )?,
        _ => return Err(Failure::Usage("unknown import action".into())),
    };
    let dir = match f.value("plugin-dir") {
        Some(dir) => dir.into(),
        None => home_dir("XDG_CONFIG_HOME", ".config")
            .map_err(failed)?
            .join("arca/import/plugins"),
    };
    if action == "plugins" {
        return match discovery::list(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(json!([]))),
            v => v.map(Some).map_err(failed),
        };
    }
    let state = home_dir("XDG_STATE_HOME", ".local/state")
        .map_err(failed)?
        .join("arca/import");
    staging::private_dir(&state).map_err(failed)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    if action == "apply" {
        return apply(&rt, &f, &dir, &state).map(Some);
    }
    let plugin = Verified::load(&dir, f.required("plugin")?).map_err(failed)?;
    let source = source_ref(f.required("source")?).map_err(failed)?;
    let work = Scratch::new(&state).map_err(failed)?;
    rt.block_on(async {
        let mut client = Session::start(&plugin, &work.0)?;
        let i = inspect(&mut client, &source).await?;
        if action == "inspect" {
            return Ok(Some(serde_json::to_value(i)?));
        }
        let options = Options {
            rehearsal: f.switch("rehearsal"),
        };
        let p = plan(&mut client, &i, &options).await?;
        eprintln!(
            "Make this plan while everything on the source still runs. Docker unmounts a volume that has its own disk when it stops, and a plan does not see that disk then. {STOP}"
        );
        let saved = SavedPlan {
            plugin: plugin.manifest.name,
            plugin_sha256: plugin.manifest.sha256,
            source_ref: source,
            options,
            plan_digest: p.digest()?,
            plan: p,
        };
        if let Some(out) = f.value("out") {
            save(Path::new(out), &saved)?;
            Ok(Some(json!({"plan_digest":saved.plan_digest,"out":out})))
        } else {
            Ok(Some(serde_json::to_value(saved)?))
        }
    })
    .map_err(failed)
}

/// When a copy was begun. Its data can be this old, however late the apply finished.
#[derive(Serialize, serde::Deserialize)]
struct Copied {
    started_at: u64,
}
impl Copied {
    fn now() -> u64 {
        std::time::UNIX_EPOCH
            .elapsed()
            .map_or(0, |since| since.as_secs())
    }
    fn at(&self) -> String {
        arca_mcp::auth::format_rfc3339(self.started_at)
    }
    fn age(&self) -> u64 {
        Self::now().saturating_sub(self.started_at)
    }
    fn told(&self) -> String {
        let minutes = self.age() / 60;
        let (days, hours) = (minutes / 1440, minutes / 60 % 24);
        format!(
            "the copy begun at {}, {days} days {hours} hours {} minutes ago",
            self.at(),
            minutes % 60
        )
    }
}
/// Start the plugin in `dir` and check that the source still gives the approved plan.
async fn open(plugin: &Verified, s: &SavedPlan, dir: &Path, mode: Identity) -> io::Result<Session> {
    staging::private_dir(dir)?;
    let mut client = Session::start(plugin, dir)?;
    let i = inspect(&mut client, &s.source_ref).await?;
    let options = Options {
        rehearsal: mode == Identity::Rehearsal,
    };
    if plan(&mut client, &i, &options).await?.digest()? != s.plan_digest {
        return Err(invalid(
            "the source, its mounts or the plan changed since the plan was made; make a new plan",
        ));
    }
    Ok(client)
}
/// Remove what an earlier apply left, except the lock this apply holds and the plugin's directory
/// that the new copy compares with the source.
fn clear(work: &Path) -> io::Result<()> {
    let plugin = work.join("plugin");
    // A new folder, because a plugin that outlived its apply still runs in the old one.
    let next = Scratch::new(work)?;
    let tree = plugin.join(wire::KEPT);
    let kept = fs::symlink_metadata(&tree).is_ok_and(|m| m.is_dir());
    if kept {
        let to = next.0.join(wire::KEPT);
        staging::private_dir(to.parent().expect("a folder in the plugin's folder"))?;
        fs::rename(&tree, to)?;
    }
    for entry in fs::read_dir(work)? {
        let entry = entry?;
        if entry.file_name() == "lock" || entry.path() == next.0 {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    if kept {
        fs::rename(&next.0, plugin)?;
    }
    Ok(())
}
/// A stable warning code of a plugin in plain words.
fn explain(code: &str) -> String {
    match code {
        wire::VANISHED => "Files disappeared on the source during the copy. A running machine does that, and a rehearsal accepts it. A last copy does not: stop everything that writes first.".into(),
        code => code.escape_debug().to_string(),
    }
}

/// Returns the receipt, when its copy was begun, and whether an earlier apply began it.
async fn prepare(
    plugin: &Verified,
    s: &SavedPlan,
    work: &Path,
    mode: Identity,
    resume: bool,
    silence: Duration,
) -> io::Result<(Value, Copied, bool)> {
    let plugin_dir = work.join("plugin");
    let output = work.join("prepared");
    let copied_path = work.join("copy.json");
    let earlier = [&plugin_dir, &output, &work.join("source.part")]
        .iter()
        .any(|path| path.exists());
    let reused = earlier && resume;
    let copied = if reused {
        let copied: Copied = read(&copied_path).map_err(|_| {
            invalid("Arca does not know how old the earlier copy is; run apply without --resume to copy again")
        })?;
        if mode == Identity::FencedCutover {
            return Err(io::Error::other(format!(
                "--resume would continue with {}. Arca cannot tell that the source was already stopped then, so this is not a last copy. Run apply without --resume: it keeps the files copied so far and brings them up to date. {STOP}",
                copied.told()
            )));
        }
        eprintln!(
            "--resume continues with {}. Later changes on the source are not in it.",
            copied.told()
        );
        copied
    } else {
        if earlier {
            // An unreachable or changed source must not cost the owner the earlier copy.
            let check = Scratch::new(work)?;
            drop(open(plugin, s, &check.0, mode).await?);
        }
        clear(work)?;
        let copied = Copied {
            started_at: Copied::now(),
        };
        save(&copied_path, &copied)?;
        copied
    };
    let mut client = open(plugin, s, &plugin_dir, mode).await?;
    client.allow_silence(silence);
    let disk_path = output.join("root.ext4");
    if output.exists() {
        let record: Value = read(&output.join("receipt.json"))?;
        if record["plan_digest"] != s.plan_digest
            || record["sha256"] != wire::hash_reader(File::open(&disk_path)?)?
            || record["bytes"] != fs::metadata(disk_path)?.len()
        {
            return Err(invalid("prepared artifact receipt mismatch"));
        }
        return Ok((record, copied, reused));
    }
    let (disk, ..) = s.plan.vm()?;
    let staged = work.join("source.part");
    let result = staging::extract(&mut client, disk, &s.plan_digest, &staged, resume).await;
    let receipt = match result {
        Ok(receipt) => receipt,
        Err(error) => {
            if !resume {
                let r = Receipt {
                    plan_digest: s.plan_digest.clone(),
                    artifact_id: disk.id.clone(),
                    bytes: 0,
                    sha256: wire::sha(&[]),
                };
                let _ = client
                    .call::<Evidence>("rollback", json!({"receipt":r}))
                    .await;
            }
            return Err(error);
        }
    };
    let ok: Evidence = client.call("verify", json!({"receipt":receipt})).await?;
    if !ok.ok {
        return Err(invalid("plugin could not verify extracted artifact"));
    }
    let scratch = Scratch::new(work)?;
    let mut image = OfflineImage::new(&staged, &scratch.0)?;
    let rows = normalize(&mut image, mode)?;
    let path = image.artifact();
    let record = json!({"plan_digest":s.plan_digest,"source_sha256":receipt.sha256,"sha256":wire::hash_reader(File::open(&path)?)?,
        "bytes":fs::metadata(&path)?.len(),"passes":rows,"warnings":ok.warnings});
    let cleanup: Evidence = client.call("rollback", json!({"receipt":receipt})).await?;
    if !cleanup.ok {
        return Err(invalid("plugin cleanup failed"));
    }
    save(&scratch.0.join("receipt.json"), &record)?;
    fs::rename(&scratch.0, output)?;
    fs::remove_file(staged)?;
    Ok((record, copied, reused))
}
fn apply(
    rt: &tokio::runtime::Runtime,
    f: &Flags,
    dir: &Path,
    state: &Path,
) -> Result<Value, Failure> {
    let s: SavedPlan = read(Path::new(f.required("plan")?)).map_err(failed)?;
    let plugin = Verified::load(dir, &s.plugin).map_err(failed)?;
    if s.plan.digest().map_err(failed)? != s.plan_digest
        || s.plugin_sha256 != plugin.manifest.sha256
    {
        return Err(failed(invalid("plan or plugin digest mismatch")));
    }
    s.plan.vm().map_err(failed)?;
    let rehearsal = s.options.rehearsal || f.switch("rehearsal");
    let mode = match (rehearsal, f.switch("source-fenced")) {
        (true, false) => Identity::Rehearsal,
        (false, true) => Identity::FencedCutover,
        _ => {
            return Err(Failure::Usage(format!(
                "choose --rehearsal to try the import, or --source-fenced for the last copy, which says that the source is stopped. {STOP}"
            )));
        }
    };
    let silence = match f.value("max-silence") {
        None => SILENCE,
        Some(text) => text
            .parse()
            .ok()
            .filter(|minutes| (1..=10_080).contains(minutes))
            .map(|minutes: u64| Duration::from_secs(minutes * 60))
            .ok_or_else(|| Failure::Usage("--max-silence takes minutes, from 1 to 10080".into()))?,
    };
    if !f.switch("dry-run") {
        f.required("peer")?;
        f.required("token-file")?;
        crate::load_node_config_to(f, crate::Does::Acts)?;
    }
    if let Some(id) = f.value("tenant")
        && !arca_api::limits::tenant_id_ok(id)
    {
        return Err(Failure::Usage("invalid tenant ID".into()));
    }
    let key = wire::sha(
        &serde_json::to_vec(&json!([
            s.plugin_sha256,
            s.source_ref,
            s.plan_digest,
            rehearsal
        ]))
        .expect("JSON fields"),
    );
    let work = state.join(key);
    if mode == Identity::FencedCutover {
        eprintln!("--source-fenced says that the source is stopped and stays so. {STOP}");
    } else {
        eprintln!("A rehearsal is not the last copy. {STOP}");
    }
    deliver(rt, f, &plugin, &s, &work, mode, silence)
        .inspect_err(|_| eprintln!("The files of this import are in {}", work.display()))
}
fn deliver(
    rt: &tokio::runtime::Runtime,
    f: &Flags,
    plugin: &Verified,
    s: &SavedPlan,
    work: &Path,
    mode: Identity,
    silence: Duration,
) -> Result<Value, Failure> {
    let (_, name, vcpu, mem_mib) = s.plan.vm().map_err(failed)?;
    staging::private_dir(work).map_err(failed)?;
    let lock = staging::private_file(&work.join("lock"), false).map_err(failed)?;
    lock.try_lock()
        .map_err(|_| failed(invalid("another apply holds the staging directory")))?;
    let (record, copied, reused) = rt
        .block_on(prepare(plugin, s, work, mode, f.switch("resume"), silence))
        .map_err(failed)?;
    let hash = record["sha256"]
        .as_str()
        .filter(|h| wire::digest_ok(h))
        .ok_or_else(|| failed(invalid("invalid prepared digest")))?;
    let disk_name = format!("sha256-{hash}.ext4");
    let mut create = json!({"name":name,"template":crate::workspace::IMPORTED,"settings":{"vcpu":vcpu,"memMib":mem_mib,"diskImage":disk_name},"start":true});
    if let Some(tenant) = f.value("tenant") {
        create["tenant"] = tenant.into();
    }
    let path = work.join("prepared/root.ext4");
    let mut copy = json!({"started_at":copied.at(),"age_seconds":copied.age(),"reused":reused});
    let warnings: Vec<_> = record["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| w["code"].as_str().map(explain))
        .collect();
    if !warnings.is_empty() {
        eprintln!("{}", warnings.join("\n"));
        copy["warnings"] = json!(warnings);
    }
    let mut result = json!({"artifact":record,"copy":copy,"path":path,"actions":[{"command":"vm-import push","resume":true,"name":disk_name},{"verb":"service_create","arguments":create}]});
    if f.switch("dry-run") {
        return Ok(result);
    }
    let peer = f.required("peer")?;
    let mut config = vec![];
    if let Some(path) = f.value("config") {
        config = vec!["--config".into(), path.to_owned()];
    }
    // Ask the receiver on every apply. Its content-addressed resume either proves
    // the complete image, continues a partial upload, or republishes a removed image.
    let mut push = vec![
        "push".into(),
        peer.into(),
        path.to_str()
            .ok_or_else(|| failed(invalid("invalid staging path")))?
            .into(),
        "--name".into(),
        disk_name.clone(),
        "--resume".into(),
    ];
    push.extend(config.clone());
    let receipt = crate::raw_import::command(&push)?
        .ok_or_else(|| failed(invalid("missing upload receipt")))?;
    if receipt["sha256"] != hash
        || receipt["name"] != disk_name
        || receipt["bytes"] != record["bytes"]
    {
        return Err(failed(invalid("receiver digest mismatch")));
    }
    let mut call = vec![
        "--peer".into(),
        peer.into(),
        "service_create".into(),
        "--token-file".into(),
        f.required("token-file")?.into(),
        "--args".into(),
        create.to_string(),
    ];
    call.extend(config);
    result["service"] = crate::cmd_call::call(&call)?.unwrap_or(Value::Null);
    // Delivered, so no later apply needs the files to compare.
    let kept = work.join("plugin");
    if kept.exists()
        && let Err(e) = fs::remove_dir_all(&kept)
    {
        eprintln!("Remove {} by hand: {e}", kept.display());
    }
    Ok(result)
}
