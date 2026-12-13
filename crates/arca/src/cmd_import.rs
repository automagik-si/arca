//! Operator entry point for arca.import/v1. Only this module chooses native actions.
use crate::{Failure, Flags, parse_flags};
use arca_import::{
    self as wire, Evidence, ImportPlan, Inventory, Options, Receipt, SavedPlan,
    discovery::{self, Verified},
    invalid,
    rpc::Session,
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
};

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

async fn prepare(
    plugin: &Verified,
    s: &SavedPlan,
    work: &Path,
    mode: Identity,
    resume: bool,
) -> io::Result<Value> {
    let plugin_dir = work.join("plugin");
    staging::private_dir(&plugin_dir)?;
    let mut client = Session::start(plugin, &plugin_dir)?;
    let i = inspect(&mut client, &s.source_ref).await?;
    if plan(
        &mut client,
        &i,
        &Options {
            rehearsal: mode == Identity::Rehearsal,
        },
    )
    .await?
    .digest()?
        != s.plan_digest
    {
        return Err(invalid("source or plan changed since inspection"));
    }
    let output = work.join("prepared");
    let disk_path = output.join("root.ext4");
    if resume && output.exists() {
        let record: Value = read(&output.join("receipt.json"))?;
        if record["plan_digest"] != s.plan_digest
            || record["sha256"] != wire::hash_reader(File::open(&disk_path)?)?
            || record["bytes"] != fs::metadata(disk_path)?.len()
        {
            return Err(invalid("prepared artifact receipt mismatch"));
        }
        return Ok(record);
    }
    if output.exists() {
        return Err(invalid("prepared artifact exists; use --resume"));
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
        "bytes":fs::metadata(&path)?.len(),"passes":rows});
    let cleanup: Evidence = client.call("rollback", json!({"receipt":receipt})).await?;
    if !cleanup.ok {
        return Err(invalid("plugin cleanup failed"));
    }
    save(&scratch.0.join("receipt.json"), &record)?;
    fs::rename(&scratch.0, output)?;
    fs::remove_file(staged)?;
    Ok(record)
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
    let (_, name, vcpu, mem_mib) = s.plan.vm().map_err(failed)?;
    let rehearsal = s.options.rehearsal || f.switch("rehearsal");
    let mode = match (rehearsal, f.switch("source-fenced")) {
        (true, false) => Identity::Rehearsal,
        (false, true) => Identity::FencedCutover,
        _ => {
            return Err(Failure::Usage(
                "choose rehearsal or attest the cutover source is fenced with --source-fenced"
                    .into(),
            ));
        }
    };
    let dry = f.switch("dry-run");
    if !dry {
        f.required("peer")?;
        f.required("token-file")?;
        crate::node_config_path(f)?;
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
    staging::private_dir(&work).map_err(failed)?;
    let lock = staging::private_file(&work.join("lock"), false).map_err(failed)?;
    lock.try_lock()
        .map_err(|_| failed(invalid("another apply holds the staging directory")))?;
    let record = rt
        .block_on(prepare(&plugin, &s, &work, mode, f.switch("resume")))
        .map_err(failed)?;
    let hash = record["sha256"]
        .as_str()
        .filter(|h| wire::digest_ok(h))
        .ok_or_else(|| failed(invalid("invalid prepared digest")))?;
    let disk_name = format!("{hash}.ext4");
    let mut create = json!({"name":name,"template":crate::workspace::IMPORTED,"settings":{"vcpu":vcpu,"memMib":mem_mib,"diskImage":disk_name},"start":true});
    if let Some(tenant) = f.value("tenant") {
        create["tenant"] = tenant.into();
    }
    let path = work.join("prepared/root.ext4");
    let mut result = json!({"artifact":record,"path":path,"actions":[{"command":"vm-import push","resume":true,"name":disk_name},{"verb":"service_create","arguments":create}]});
    if dry {
        return Ok(result);
    }
    let peer = f.required("peer")?;
    let config_path = crate::node_config_path(f)?.path;
    let config = vec![
        "--config".to_string(),
        config_path
            .to_str()
            .ok_or_else(|| failed(invalid("invalid config path")))?
            .to_owned(),
    ];
    let destination = wire::sha(
        &serde_json::to_vec(&json!([
            peer,
            config_path.canonicalize().map_err(failed)?,
            hash
        ]))
        .expect("JSON fields"),
    );
    let published = work.join(format!("uploaded-{destination}.json"));
    let upload = if f.switch("resume") && published.is_file() {
        read(&published).map_err(failed)?
    } else {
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
        save(&published, &receipt).map_err(failed)?;
        receipt
    };
    if upload["sha256"] != hash || upload["name"] != disk_name || upload["bytes"] != record["bytes"]
    {
        return Err(failed(invalid("invalid published receipt")));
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
    Ok(result)
}
