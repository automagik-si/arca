//! Write-only node credentials and the non-secret record that authorizes cleanup of a service's devices.
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Mutex},
};

use arca_api::Scope;
use arca_kernel::canon::Digest;
use arca_mcp::{CallError, Caller, ToolHandler};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    config::NodeConfig,
    github_api::Secret,
    handlers::secret_dir,
    local_onboard::atomic_private,
    service::ServiceConfig,
    tailscale_api::{self, Client, MintWindow, MintedKey},
};

// A name that the service entry and provider secret reference grammars cannot name.
const OAUTH_OWNER: &str = "_tailscale-oauth";
const OAUTH_FILE: &str = "client.json";
const METADATA_FILE: &str = "tailscale-oauth.json";
const MINTED_FILE: &str = "tailscale-minted.json";
const MAX_OAUTH_FILE: usize = 8192;
const MAX_MINTED_FILE: usize = 4 * 1024 * 1024;
const MAX_MINT_WINDOWS: usize = 16;
pub(crate) const DEFAULT_KEY: &str = "TAILSCALE_AUTHKEY";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OAuth {
    client_id: String,
    #[serde(deserialize_with = "tailscale_api::read_secret")]
    client_secret: Secret,
    tag: String,
    tailnet: String,
}

impl OAuth {
    fn valid(&self) -> bool {
        tailscale_api::client_id_ok(&self.client_id)
            && tailscale_api::client_secret_ok(&self.client_secret)
            && tailscale_api::tag_ok(&self.tag)
            && tailscale_api::tailnet_ok(&self.tailnet)
    }

    fn metadata(&self) -> Value {
        let mut prefix = self.client_id.chars().take(6).collect::<String>();
        if prefix.len() < self.client_id.len() {
            prefix.push_str("...");
        }
        json!({"clientIdPrefix": prefix, "tag": self.tag, "tailnet": self.tailnet})
    }

    // '-' resolves relative to the OAuth client. After a client ID change it may denote a different tailnet.
    fn default_tailnet_client(&self) -> Option<String> {
        (self.tailnet == "-").then(|| Digest::of(self.client_id.as_bytes()).to_hex())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MintRecord {
    service: String,
    tenant: Option<String>,
    service_id: String,
    instance: String,
    key_id: String,
    tag: String,
    tailnet: String,
    default_tailnet_client: Option<String>,
    minted_at: u64,
    // Older records have no expiration and cannot authorize a device deletion.
    #[serde(default)]
    windows: Vec<MintWindow>,
}

impl MintRecord {
    fn matches(&self, service: &ServiceConfig, service_id: &str, oauth: &OAuth) -> bool {
        self.service_id == service_id
            && self.instance == service.instance
            && self.tag == oauth.tag
            && self.tailnet == oauth.tailnet
            && self.default_tailnet_client == oauth.default_tailnet_client()
    }
}

type MintRecords = BTreeMap<String, MintRecord>;

fn state_error() -> CallError {
    refused(
        "tailscale_store",
        "Tailscale state could not be read or written privately",
    )
}

fn api_error(error: tailscale_api::Error) -> CallError {
    refused("tailscale_api", error.to_string())
}

fn refused(code: &str, message: impl Into<String>) -> CallError {
    CallError::Refused {
        code: code.into(),
        message: message.into(),
    }
}

fn invalid(message: &str) -> CallError {
    CallError::Invalid(message.into())
}

fn checked_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_file()
                && meta.uid() == arca_approval::effective_uid().map_err(io::Error::other)?
                && meta.mode() & 0o777 == 0o600
                && meta.nlink() == 1 =>
        {
            Ok(Some(meta))
        }
        Ok(_) => Err(io::Error::other("unsafe Tailscale file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_private(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let Some(meta) = checked_file(path)? else {
        return Ok(None);
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    let opened = file.metadata()?;
    if meta.ino() != opened.ino() || meta.dev() != opened.dev() || opened.len() > limit as u64 {
        return Err(io::Error::other("unexpected Tailscale file"));
    }
    let mut body = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut body)?;
    if body.len() > limit {
        return Err(io::Error::other("Tailscale file too large"));
    }
    Ok(Some(body))
}

fn check_dir(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_dir()
                && meta.mode() & 0o777 == 0o700
                && meta.uid() == arca_approval::effective_uid().map_err(io::Error::other)? =>
        {
            Ok(true)
        }
        Ok(_) => Err(io::Error::other("unsafe Tailscale secret directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn read_oauth(cfg: &NodeConfig) -> io::Result<Option<OAuth>> {
    let root = cfg.state_dir.join("secrets");
    let owner = root.join(OAUTH_OWNER);
    if !check_dir(&root)? || !check_dir(&owner)? {
        return Ok(None);
    }
    let Some(bytes) = read_private(&owner.join(OAUTH_FILE), MAX_OAUTH_FILE)? else {
        return Ok(None);
    };
    let oauth: OAuth = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid Tailscale OAuth record"))?;
    if !oauth.valid() {
        return Err(io::Error::other("invalid Tailscale OAuth record"));
    }
    Ok(Some(oauth))
}

fn write_checked(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    checked_file(&dir.join(name))?;
    atomic_private(dir, name, bytes)
}

fn remove_checked(path: &Path) -> io::Result<bool> {
    if checked_file(path)?.is_none() {
        return Ok(false);
    }
    fs::remove_file(path)?;
    File::open(
        path.parent()
            .ok_or_else(|| io::Error::other("no parent dir"))?,
    )?
    .sync_all()?;
    Ok(true)
}

pub(crate) fn handlers(
    cfg: Arc<NodeConfig>,
    writes: Arc<Mutex<()>>,
) -> Vec<(&'static str, Arc<dyn ToolHandler>)> {
    [
        "tailscale_oauth_set",
        "tailscale_oauth_status",
        "tailscale_oauth_remove",
    ]
    .into_iter()
    .map(|verb| {
        (
            verb,
            Arc::new(OAuthHandler {
                verb,
                cfg: cfg.clone(),
                writes: writes.clone(),
            }) as Arc<dyn ToolHandler>,
        )
    })
    .collect()
}

struct OAuthHandler {
    verb: &'static str,
    cfg: Arc<NodeConfig>,
    writes: Arc<Mutex<()>>,
}

impl ToolHandler for OAuthHandler {
    fn call(&self, args: Value, caller: &Caller) -> Result<Value, CallError> {
        let setting = self.verb == "tailscale_oauth_set";
        if self.verb != "tailscale_oauth_status" && caller.scope < Scope::Doctor {
            return Err(CallError::Forbidden {
                verb: self.verb.into(),
            });
        }
        let object = args
            .as_object()
            .ok_or_else(|| invalid("arguments: expected an object"))?;
        let allowed = if setting {
            &["clientId", "clientSecret", "tag", "tailnet"][..]
        } else {
            &[]
        };
        if object
            .keys()
            .any(|field| !allowed.contains(&field.as_str()))
        {
            return Err(invalid("arguments: unexpected Tailscale OAuth field"));
        }
        let _write = self.writes.lock().map_err(|_| state_error())?;
        let state = &self.cfg.state_dir;
        match self.verb {
            "tailscale_oauth_set" => {
                let oauth = oauth_args(&args)?;
                let mut metadata = oauth.metadata();
                let dir = secret_dir(&self.cfg, OAUTH_OWNER)?;
                if !check_dir(&state.join("secrets")).map_err(|_| state_error())?
                    || !check_dir(&dir).map_err(|_| state_error())?
                {
                    return Err(state_error());
                }
                // The private record is authoritative and rotated with one rename. The metadata is a projection.
                let previous = read_private(&state.join(METADATA_FILE), MAX_OAUTH_FILE)
                    .map_err(|_| state_error())?;
                write_checked(state, METADATA_FILE, metadata.to_string().as_bytes())
                    .map_err(|_| state_error())?;
                let credential = json!({
                    "clientId": oauth.client_id, "clientSecret": oauth.client_secret.expose(),
                    "tag": oauth.tag, "tailnet": oauth.tailnet,
                });
                if write_checked(&dir, OAUTH_FILE, credential.to_string().as_bytes()).is_err() {
                    if let Some(bytes) = previous {
                        let _ = write_checked(state, METADATA_FILE, &bytes);
                    } else {
                        let _ = remove_checked(&state.join(METADATA_FILE));
                    }
                    return Err(state_error());
                }
                metadata["ok"] = json!(true);
                Ok(metadata)
            }
            "tailscale_oauth_status" => {
                let oauth = read_oauth(&self.cfg).map_err(|_| state_error())?;
                let mut metadata = oauth.as_ref().map_or_else(|| json!({}), OAuth::metadata);
                metadata["configured"] = json!(oauth.is_some());
                Ok(metadata)
            }
            "tailscale_oauth_remove" => {
                let root = state.join("secrets");
                let dir = root.join(OAUTH_OWNER);
                checked_file(&state.join(METADATA_FILE)).map_err(|_| state_error())?;
                let mut removed = false;
                if check_dir(&root).map_err(|_| state_error())?
                    && check_dir(&dir).map_err(|_| state_error())?
                {
                    removed = remove_checked(&dir.join(OAUTH_FILE)).map_err(|_| state_error())?;
                }
                removed |= remove_checked(&state.join(METADATA_FILE)).map_err(|_| state_error())?;
                Ok(json!({"ok": true, "removed": removed}))
            }
            _ => Err(state_error()),
        }
    }
}

fn oauth_args(args: &Value) -> Result<OAuth, CallError> {
    let client_id = args["clientId"]
        .as_str()
        .filter(|id| tailscale_api::client_id_ok(id))
        .ok_or_else(|| {
            invalid("clientId: expected 1 to 128 printable ASCII characters without spaces")
        })?;
    let client_secret = args["clientSecret"]
        .as_str()
        .map(Secret::new)
        .filter(tailscale_api::client_secret_ok)
        .ok_or_else(|| invalid("clientSecret: expected 1 to 512 characters"))?;
    let tag = args.get("tag").map(Value::as_str).unwrap_or(Some(tailscale_api::DEFAULT_TAG))
        .filter(|tag| tailscale_api::tag_ok(tag))
        .ok_or_else(|| invalid("tag: expected tag: followed by 1 to 63 lowercase letters, digits or hyphens, starting with a letter or digit"))?;
    let tailnet = args.get("tailnet").map(Value::as_str).unwrap_or(Some(tailscale_api::DEFAULT_TAILNET))
        .filter(|tailnet| tailscale_api::tailnet_ok(tailnet))
        .ok_or_else(|| invalid("tailnet: expected - or 1 to 128 ASCII letters, digits, dots, underscores or hyphens, without a dot-only path segment or consecutive dots"))?;
    Ok(OAuth {
        client_id: client_id.into(),
        client_secret,
        tag: tag.into(),
        tailnet: tailnet.into(),
    })
}

fn read_records(state: &Path) -> io::Result<MintRecords> {
    read_private(&state.join(MINTED_FILE), MAX_MINTED_FILE)?
        .map(|body| serde_json::from_slice(&body).map_err(io::Error::other))
        .transpose()
        .map(|records| records.unwrap_or_default())
}

fn write_records(state: &Path, records: &MintRecords) -> io::Result<()> {
    let bytes = serde_json::to_vec(records).map_err(io::Error::other)?;
    if bytes.len() > MAX_MINTED_FILE {
        return Err(io::Error::other("Tailscale mint record store is full"));
    }
    write_checked(state, MINTED_FILE, &bytes)
}

fn client(override_client: Option<&Client>) -> Result<std::borrow::Cow<'_, Client>, CallError> {
    match override_client {
        Some(client) => Ok(std::borrow::Cow::Borrowed(client)),
        None => Client::new()
            .map(std::borrow::Cow::Owned)
            .map_err(api_error),
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, CallError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| api_error(tailscale_api::Error::Setup))
}

pub(crate) struct Mint {
    oauth: OAuth,
    records: MintRecords,
    key: MintedKey,
}

impl Mint {
    pub(crate) fn request(
        cfg: &NodeConfig,
        service: &ServiceConfig,
        api: Option<&Client>,
    ) -> Result<Self, CallError> {
        let oauth = read_oauth(cfg).map_err(|_| state_error())?.ok_or_else(|| {
            refused(
                "tailscale_unconfigured",
                "Set this node's Tailscale OAuth client with tailscale_oauth_set",
            )
        })?;
        let records = read_records(&cfg.state_dir).map_err(|_| state_error())?;
        let client = client(api)?;
        let key = runtime()?
            .block_on(client.mint(
                &oauth.client_id,
                &oauth.client_secret,
                &oauth.tailnet,
                &oauth.tag,
                &service.instance,
            ))
            .map_err(api_error)?;
        Ok(Self {
            oauth,
            records,
            key,
        })
    }

    /// The immutable file name uses the same value digest as service_secret_set. The ledger is durable before
    /// the desired state can refer to the file, so any key a service can use has a cleanup record.
    pub(crate) fn store(
        mut self,
        cfg: &NodeConfig,
        service: &ServiceConfig,
        service_id: String,
        key: &str,
        now: u64,
    ) -> Result<(String, Value), CallError> {
        let window = self.key.window(now).map_err(api_error)?;
        let owner = service.entry_id();
        let dir = secret_dir(cfg, &owner)?;
        let value = self.key.key.expose();
        let file = format!("v-{}", Digest::of(value.as_bytes()).to_hex());
        let path = dir.join(&file);
        let written = match read_private(&path, 4096).map_err(|_| state_error())? {
            Some(bytes) if bytes == value.as_bytes() => false,
            Some(_) => return Err(state_error()),
            None => {
                write_checked(&dir, &file, value.as_bytes()).map_err(|_| state_error())?;
                true
            }
        };
        let tenant = service.tenant.as_ref().map(|t| t.id.clone());
        let mut windows = self
            .records
            .remove(&owner)
            .filter(|record| record.matches(service, &service_id, &self.oauth))
            .map(|record| record.windows)
            .unwrap_or_default();
        windows.push(window);
        let excess = windows.len().saturating_sub(MAX_MINT_WINDOWS);
        windows.drain(..excess);
        self.records.insert(
            owner.clone(),
            MintRecord {
                service: service.name.clone(),
                tenant: tenant.clone(),
                service_id,
                instance: service.instance.clone(),
                key_id: self.key.id.clone(),
                tag: self.oauth.tag.clone(),
                tailnet: self.oauth.tailnet.clone(),
                default_tailnet_client: self.oauth.default_tailnet_client(),
                minted_at: now,
                windows,
            },
        );
        if write_records(&cfg.state_dir, &self.records).is_err() {
            if written {
                let _ = remove_checked(&path);
            }
            return Err(state_error());
        }
        let mut result = json!({
            "ok": true, "service": service.name, "instance": service.instance, "secretKey": key,
            "keyId": self.key.id, "tag": self.oauth.tag, "expiresAt": self.key.expires
        });
        if let Some(tenant) = tenant {
            result["tenant"] = json!(tenant);
        }
        Ok((
            format!("{}{owner}/{file}", arca_providers::incus::SECRET_PREFIX),
            result,
        ))
    }
}

pub(crate) fn cleanup(
    cfg: &NodeConfig,
    service: &ServiceConfig,
    service_id: &str,
    api: Option<&Client>,
) -> Option<Value> {
    let Ok(mut records) = read_records(&cfg.state_dir) else {
        eprintln!("arca: Tailscale mint records could not be read during service removal");
        return None;
    };
    let record = records.remove(&service.entry_id())?;
    let attempt = || {
        let oauth = read_oauth(cfg).ok()??;
        if !record.matches(service, service_id, &oauth) || record.windows.is_empty() {
            return None;
        }
        let client = client(api).ok()?;
        Some(runtime().ok()?.block_on(client.cleanup(
            &oauth.client_id,
            &oauth.client_secret,
            &oauth.tailnet,
            &oauth.tag,
            &service.instance,
            &record.windows,
        )))
    };
    let summary = attempt().unwrap_or_default();
    let saved = write_records(&cfg.state_dir, &records).is_ok();
    Some(json!({"deleted": summary.deleted, "complete": summary.complete && saved}))
}
