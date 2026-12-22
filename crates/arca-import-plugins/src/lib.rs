//! Reference adapters. Each binary selects one source implementation and speaks the
//! same stdio protocol as an independently installed third-party executable.
mod block;
mod ssh;
use arca_import::{
    self as wire, Artifact, Check, Chunk, Dependency, Evidence, ImportPlan, Inventory, Kind,
    Receipt, Resource, Warning, invalid,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub use block::Block;
pub use ssh::Ssh;

pub trait Runner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>>;
}
pub struct System;
impl Runner for System {
    fn run(&self, program: &str, args: &[String]) -> io::Result<Vec<u8>> {
        let mut child = Command::new(program)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .spawn()?;
        let mut output = vec![];
        let result = child
            .stdout
            .take()
            .unwrap()
            .take(wire::FRAME as u64 + 1)
            .read_to_end(&mut output);
        if result.is_err() || output.len() > wire::FRAME {
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid("source command exceeded output bound"));
        }
        if !child.wait()?.success() {
            return Err(invalid("source command failed"));
        }
        Ok(output)
    }
}
pub trait Adapter {
    fn inspect(&self, runner: &dyn Runner) -> io::Result<Inventory>;
    fn name(&self) -> &str;
    /// Return a read-only local artifact. Any plugin-owned files live under work.
    fn materialize(&self, runner: &dyn Runner, work: &Path) -> io::Result<PathBuf>;
}
fn inventory(bytes: u64, fingerprint: String, cpu: u32, ram: u64) -> Inventory {
    Inventory {
        source_fingerprint: fingerprint,
        os: "linux".into(),
        arch: "x86_64".into(),
        vcpu: cpu,
        mem_mib: ram,
        disks: vec![Artifact {
            id: "root-disk".into(),
            kind: Kind::Ext4,
            expected_bytes: bytes,
            expected_sha256: None,
        }],
        mounts: vec![],
        units: vec![],
        services: vec![],
        capabilities: wire::METHODS.map(str::to_owned).to_vec(),
        dependencies: vec![],
        warnings: vec![],
    }
}
fn plan(i: &Inventory, name: &str) -> io::Result<ImportPlan> {
    if i.disks.len() != 1 || i.arch != "x86_64" {
        return Err(invalid("unsupported source inventory"));
    }
    let resource = Resource::Vm {
        name: name.into(),
        vcpu: i.vcpu,
        mem_mib: i.mem_mib,
        disk_artifact: i.disks[0].id.clone(),
    };
    let p = ImportPlan {
        source_fingerprint: i.source_fingerprint.clone(),
        artifacts: i.disks.clone(),
        resources: vec![resource],
        dependencies: vec![Dependency {
            resource: name.into(),
            requires: i.disks[0].id.clone(),
        }],
        secret_refs: vec![],
        checks: vec![Check {
            code: "runtime-validate".into(),
        }],
        warnings: i.warnings.clone(),
    };
    p.vm()?;
    Ok(p)
}
struct State<A> {
    adapter: A,
    inventory: Inventory,
    digest: Option<String>,
    source: Option<File>,
    final_hash: Option<String>,
}
impl<A: Adapter> State<A> {
    fn extract(&mut self, params: &Value) -> io::Result<Chunk> {
        let digest = self
            .digest
            .as_deref()
            .ok_or_else(|| invalid("plan required"))?;
        let disk = &self.inventory.disks[0];
        if params["planDigest"] != digest || params["artifactId"] != disk.id {
            return Err(invalid("unplanned artifact"));
        }
        let offset = params["cursor"]
            .as_u64()
            .filter(|n| *n <= disk.expected_bytes)
            .ok_or_else(|| invalid("invalid cursor"))?;
        if self.source.is_none() {
            let work = Path::new("snapshot");
            wire::staging::private_dir(work)?;
            let path = self.adapter.materialize(&System, work)?;
            let file = File::open(path)?;
            if file.metadata()?.len() != disk.expected_bytes {
                return Err(invalid("source capacity changed"));
            }
            self.source = Some(file);
        }
        let file = self.source.as_mut().unwrap();
        file.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0; (disk.expected_bytes - offset).min(wire::CHUNK as u64) as usize];
        file.read_exact(&mut data)?;
        let next = offset + data.len() as u64;
        if next == disk.expected_bytes {
            file.rewind()?;
            self.final_hash = Some(wire::hash_reader(file)?);
        } else {
            self.final_hash = None;
        }
        Ok(Chunk {
            cursor: offset,
            next_cursor: next,
            data: STANDARD.encode(&data),
            sha256: wire::sha(&data),
            final_sha256: self.final_hash.clone(),
        })
    }
    fn verified(&self, params: &Value) -> io::Result<bool> {
        let r: Receipt = serde_json::from_value(params["receipt"].clone())?;
        Ok(self.digest.as_deref() == Some(&r.plan_digest)
            && r.artifact_id == self.inventory.disks[0].id
            && r.bytes == self.inventory.disks[0].expected_bytes
            && self.final_hash.as_deref() == Some(&r.sha256)
            && self.adapter.inspect(&System)?.source_fingerprint
                == self.inventory.source_fingerprint)
    }
}
fn dispatch<A: Adapter + serde::de::DeserializeOwned>(
    state: &mut Option<State<A>>,
    method: &str,
    params: &Value,
) -> io::Result<Value> {
    if method == "inspect" {
        let path = params["sourceRef"]
            .as_str()
            .ok_or_else(|| invalid("missing source descriptor"))?;
        let mut text = vec![];
        File::open(path)?.take(65537).read_to_end(&mut text)?;
        if text.len() > 65536 {
            return Err(invalid("descriptor too large"));
        }
        let adapter: A = serde_json::from_slice(&text)?;
        let inventory = adapter.inspect(&System)?;
        let result = serde_json::to_value(&inventory)?;
        *state = Some(State {
            adapter,
            inventory,
            digest: None,
            source: None,
            final_hash: None,
        });
        return Ok(result);
    }
    let s = state.as_mut().ok_or_else(|| invalid("inspect required"))?;
    match method {
        "plan" => {
            if params["inventory"] != serde_json::to_value(&s.inventory)? {
                return Err(invalid("inventory changed"));
            }
            let _: wire::Options = serde_json::from_value(params["options"].clone())?;
            let p = plan(&s.inventory, s.adapter.name())?;
            s.digest = Some(p.digest()?);
            Ok(serde_json::to_value(p)?)
        }
        "extract" => Ok(serde_json::to_value(s.extract(params)?)?),
        "verify" => Ok(serde_json::to_value(Evidence {
            ok: s.verified(params)?,
        })?),
        "rollback" => {
            let r: Receipt = serde_json::from_value(params["receipt"].clone())?;
            if s.digest.as_deref() != Some(&r.plan_digest)
                || r.artifact_id != s.inventory.disks[0].id
            {
                return Err(invalid("unknown receipt"));
            }
            s.source = None;
            if Path::new("snapshot").exists() {
                fs::remove_dir_all("snapshot")?;
            }
            Ok(json!({"ok":true}))
        }
        _ => Err(invalid("unknown method")),
    }
}
pub fn serve<A: Adapter + serde::de::DeserializeOwned>(name: &str) -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--manifest") {
        let digest = wire::hash_reader(File::open(std::env::current_exe()?)?)?;
        println!(
            "{}",
            json!({"name":name,"executable":name,"protocol":wire::PROTOCOL,"sha256":digest,"capabilities":wire::METHODS})
        );
        return Ok(());
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut state = None;
    loop {
        let mut line = vec![];
        if (&mut input)
            .take(wire::FRAME as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        if line.len() > wire::FRAME || line.last() != Some(&b'\n') {
            return Err(invalid("invalid request frame"));
        }
        let request: Value = serde_json::from_slice(&line)?;
        let id = &request["id"];
        let result = if request["jsonrpc"] == "2.0" && id.is_u64() {
            dispatch::<A>(
                &mut state,
                request["method"].as_str().unwrap_or(""),
                &request["params"],
            )
        } else {
            Err(invalid("invalid request"))
        };
        // No command output, source descriptor, or arbitrary error string crosses the wire.
        // A refusal names the mounts it is about.
        let reply = match result {
            Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
            Err(e) => {
                let mut error = json!({"code":-32000,"message":"source operation failed"});
                if let Some(refusal) = e.get_ref().and_then(|e| e.downcast_ref::<wire::Refusal>()) {
                    error["data"] = serde_json::to_value(refusal)?;
                }
                json!({"jsonrpc":"2.0","id":id,"error":error})
            }
        };
        let bytes = serde_json::to_vec(&reply)?;
        if bytes.len() + 1 > wire::FRAME {
            return Err(invalid("response exceeds frame bound"));
        }
        output.write_all(&bytes)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}
