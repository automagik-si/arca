mod ceph;
mod lease;

use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};

use crate::*;

pub(crate) const NOW: u64 = 100_000;
pub(crate) const TTL: u64 = 10_000;

pub(crate) fn volume(id: &str) -> VolumeId {
    VolumeId::new(id).unwrap()
}

pub(crate) fn node(seed: u8) -> NodeId {
    let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    NodeId::new(
        key.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    )
    .unwrap()
}

pub(crate) fn spec(hint: Option<&str>) -> VolumeSpec {
    VolumeSpec {
        size_bytes: 1_048_577,
        pool_hint: hint.map(String::from),
        replicated: true,
    }
}

pub(crate) fn authority(
    local: u8,
    clock: Arc<FakeClock>,
    store: Arc<dyn EpochStore>,
) -> LeaseAuthority {
    LeaseAuthority::new(node(1), "cluster", node(local), "storage", clock, store).unwrap()
}

pub(crate) fn memory_authority(local: u8) -> LeaseAuthority {
    authority(
        local,
        Arc::new(FakeClock::new(NOW)),
        Arc::new(MemoryEpochStore::default()),
    )
}

pub(crate) fn lease(id: &VolumeId, epoch: u64, holder: u8, fence: Option<u8>) -> SignedLease {
    let mut lease = SignedLease {
        cluster_id: "cluster".into(),
        resource_id: format!("storage:{id}"),
        holder_node_id: node(holder).to_string(),
        fence_target_node_id: fence.map(|byte| node(byte).to_string()),
        epoch,
        issued_at_ms: NOW,
        ttl_ms: TTL,
        witness_node_id: node(1).to_string(),
        witness_sig: String::new(),
    };
    sign(&mut lease, 1);
    lease
}

fn sign(lease: &mut SignedLease, signer: u8) {
    fn field(bytes: &mut Vec<u8>, value: &str) {
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    let mut bytes = b"arca-witness-lease-v1\0".to_vec();
    field(&mut bytes, &lease.cluster_id);
    field(&mut bytes, &lease.resource_id);
    bytes.extend_from_slice(&lease.epoch.to_be_bytes());
    field(&mut bytes, &lease.holder_node_id);
    bytes.push(u8::from(lease.fence_target_node_id.is_some()));
    if let Some(target) = &lease.fence_target_node_id {
        field(&mut bytes, target);
    }
    bytes.extend_from_slice(&lease.issued_at_ms.to_be_bytes());
    bytes.extend_from_slice(&lease.ttl_ms.to_be_bytes());
    field(&mut bytes, &lease.witness_node_id);
    lease.witness_sig = STANDARD.encode(
        SigningKey::from_bytes(&[signer; 32])
            .sign(&bytes)
            .to_bytes(),
    );
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new() -> Self {
        loop {
            let seq = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("arca-storage-test-{}-{seq}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory: {err}"),
            }
        }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub(crate) struct Invocation {
    program: &'static str,
    suffix: Vec<&'static str>,
    output: Result<CommandOutput, StorageError>,
}

impl Invocation {
    pub(crate) fn ok(program: &'static str, suffix: &[&'static str], stdout: &str) -> Self {
        Self {
            program,
            suffix: suffix.into(),
            output: Ok(CommandOutput {
                status_code: 0,
                stdout: stdout.into(),
                stderr: String::new(),
            }),
        }
    }

    pub(crate) fn failed(program: &'static str, suffix: &[&'static str]) -> Self {
        Self {
            program,
            suffix: suffix.into(),
            output: Ok(CommandOutput {
                status_code: 5,
                stdout: String::new(),
                stderr: "failed".into(),
            }),
        }
    }
}

type Call = (String, Vec<String>);

#[derive(Default)]
pub(crate) struct FakeCommandRunner {
    script: Mutex<VecDeque<Invocation>>,
    calls: Mutex<Vec<Call>>,
}

impl FakeCommandRunner {
    pub(crate) fn new(script: impl IntoIterator<Item = Invocation>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.into_iter().collect()),
            ..Self::default()
        })
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    pub(crate) fn assert_complete(&self) {
        assert!(
            self.script.lock().unwrap().is_empty(),
            "expected more commands"
        );
    }
}

impl CommandRunner for FakeCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, StorageError> {
        self.calls.lock().unwrap().push((
            program.into(),
            args.iter().map(|arg| (*arg).into()).collect(),
        ));
        let invocation = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected {program} {args:?}"));
        assert_eq!(invocation.program, program);
        assert!(
            args.ends_with(&invocation.suffix),
            "expected suffix {:?}, got {args:?}",
            invocation.suffix
        );
        invocation.output
    }
}

#[test]
fn validation_covers_identifier_and_size_boundaries() {
    for bad in ["", "-x", "A", "a/b", "a.b", "a@b", "a b", "a\n", "a\0", "à"] {
        assert!(VolumeId::new(bad).is_err(), "{bad:?}");
    }
    assert!(VolumeId::new("a".repeat(63)).is_ok());
    assert!(VolumeId::new("a".repeat(64)).is_err());
    assert!(serde_json::from_str::<VolumeId>(r#""../invalid""#).is_err());
    assert!(NodeId::new(node(2).as_str().to_uppercase()).is_err());
    assert!(NodeId::new("g".repeat(64)).is_err());
    assert!(NodeId::new("a".repeat(63)).is_err());
    for bad in ["", "-rf", ".hidden", "a@b", "../x", "a..b", "a b", "a\0"] {
        assert!(SnapshotName::new(bad).is_err(), "{bad:?}");
    }
    assert!(SnapshotName::new("A.1_b-c").is_ok());
    assert!(SnapshotName::new("s".repeat(64)).is_err());
    for (size_bytes, valid) in [
        (0, false),
        ((1 << 20) - 1, false),
        (1 << 20, true),
        (64 << 40, true),
        ((64 << 40) + 1, false),
    ] {
        assert_eq!(
            VolumeSpec {
                size_bytes,
                ..spec(None)
            }
            .validate()
            .is_ok(),
            valid
        );
    }
}
