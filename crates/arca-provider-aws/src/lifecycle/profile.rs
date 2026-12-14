use super::{ArcaAction, ProviderProvision, ProviderRelease, ProviderScale};
use arca_provider::{
    journal::Error,
    wire::{Digest, MicroVMExtension, ResourceKey, Spec},
};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct Owner {
    pub created: Digest,
    pub external: Digest,
    pub fence: (u64, u64),
    pub image: String,
}

impl Owner {
    pub fn name(&self) -> String {
        format!("arca-{}", &self.created.to_hex()[..32])
    }
}

#[derive(Clone, Serialize)]
pub struct Capacity {
    pub accelerator: String,
    pub count: u32,
}

#[derive(Clone, Serialize)]
pub struct Vm {
    pub zone: String,
    pub machine: String,
    pub ami: String,
    pub persistent_state: bool,
    /// A dedicated, targeted reservation in this VM's zone.
    pub capacity: Option<Capacity>,
    /// Inventory identity, required only for release.
    pub instance_id: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct Intent {
    pub nonce: Digest,
    pub target: ResourceKey,
    pub image: String,
    pub subnet: String,
    pub security_group: String,
    pub vm: Option<Vm>,
    pub previous: Option<Owner>,
    pub public_ip: bool,
    pub nested: bool,
    pub kvm: bool,
    /// Fargate desired count. Zero is also the cold start default.
    pub desired: u32,
}

pub(super) enum Profile {
    Lambda,
    Spot,
    Anchor,
    Gpu,
}

fn digest(value: &impl Serialize) -> Result<Digest, Error> {
    Ok(Digest::of(
        &serde_json::to_vec(value).map_err(|_| Error::Denied)?,
    ))
}

pub(super) fn identifier(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|v| {
        matches!(v.len(), 8 | 17)
            && v.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

pub(super) fn pinned(image: &str) -> Result<Digest, Error> {
    let (repo, hash) = image.split_once("@sha256:").ok_or(Error::Denied)?;
    if repo.len() > 255
        || !repo.contains('/')
        || !repo.split('/').all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphanumeric())
                && part.ends_with(|c: char| c.is_ascii_alphanumeric())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b))
        })
        || hash.len() != 64
        || hash.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err(Error::Denied);
    }
    Digest::from_hex(hash).map_err(|_| Error::Denied)
}

impl Intent {
    pub fn op_id(&self) -> Result<Digest, Error> {
        digest(&("arca.aws/v1", self))
    }

    pub fn attestation(&self) -> Result<Digest, Error> {
        self.attest(&self.image)
    }

    pub(super) fn attest(&self, image: &str) -> Result<Digest, Error> {
        digest(&("arca.aws/image/v1", image, self.vm.as_ref().map(|v| &v.ami)))
    }

    pub(super) fn arn(&self, service: &str, resource: &str) -> String {
        format!(
            "arn:aws:{service}:{}:{}:{resource}",
            self.target.region.as_str(),
            self.target.scope.provider_account.as_str()
        )
    }

    pub(super) fn validate(
        &self,
        spec: &Spec,
        action: ArcaAction,
        fence: (u64, u64),
    ) -> Result<Profile, Error> {
        use Profile::*;
        let scale = spec.placement().scale;
        let image = pinned(&self.image)?;
        if self.nested
            || self.kvm
            || self.public_ip
            || !identifier(&self.subnet, "subnet-")
            || !identifier(&self.security_group, "sg-")
            || scale.max == 0
            || scale.min > scale.max
            || scale.concurrency == 0
            || self.desired > scale.max
        {
            return Err(Error::Denied);
        }
        let release = action == ProviderRelease;
        match (&self.previous, action) {
            (None, ProviderProvision) => (),
            (Some(old), ProviderScale | ProviderRelease) if old.fence.0 > 0 && old.fence.1 > 0 => {
                pinned(&old.image)?;
                if (!release && (old.fence.0 > fence.0 || old.fence.1 > fence.1))
                    || (old.image != self.image
                        && (release || self.target.kind.as_str() != "lambda"))
                {
                    return Err(Error::Denied);
                }
            }
            _ => return Err(Error::Denied),
        }
        let kind = self.target.kind.as_str();
        let target = self.target.external_id.as_str();
        let arm = |s: &str| matches!(s, "arm64" | "aarch64");
        let x86 = |s: &str| matches!(s, "amd64" | "x86_64");
        let profile = if let Some(vm) = &self.vm {
            let (family, size) = vm.machine.split_once('.').ok_or(Error::Denied)?;
            if !vm.persistent_state
                || scale.min != 1
                || action == ProviderScale
                || !vm
                    .zone
                    .strip_prefix(self.target.region.as_str())
                    .is_some_and(|z| z.len() == 1 && z.as_bytes()[0].is_ascii_lowercase())
                || !identifier(&vm.ami, "ami-")
                || release != vm.instance_id.is_some()
                || (!release && family != target)
            {
                return Err(Error::Denied);
            }
            match (spec, &vm.capacity) {
                (Spec::Host(h), None)
                    if h.image == image
                        && h.persistent_state
                        && arm(h.architecture.as_str())
                        && h.cores > 0
                        && h.memory_mib > 0
                        && h.disk_gib > 0
                        && (release || kind == "graviton_anchor")
                        && matches!(
                            (family, size),
                            (
                                "t4g",
                                "nano"
                                    | "micro"
                                    | "small"
                                    | "medium"
                                    | "large"
                                    | "xlarge"
                                    | "2xlarge"
                            ) | (
                                "c7g" | "c8g",
                                "medium"
                                    | "large"
                                    | "xlarge"
                                    | "2xlarge"
                                    | "4xlarge"
                                    | "8xlarge"
                                    | "12xlarge"
                                    | "16xlarge"
                            ) | ("c8g", "24xlarge" | "48xlarge")
                        ) =>
                {
                    Anchor
                }
                (Spec::Endpoint(e), Some(cap))
                    if e.revision == image
                        && x86(e.architecture.as_str())
                        && e.extension == MicroVMExtension::Machine
                        && e.private_ingress
                        && e.private_egress
                        && e.timeout_ms > 0
                        && (release || kind == "regional_gpu")
                        && e.accelerator
                            .as_ref()
                            .is_some_and(|a| a.as_str() == cap.accelerator)
                        && matches!(
                            (family, cap.accelerator.as_str()),
                            ("g7e", "nvidia-rtx-pro-6000")
                                | ("g6e", "nvidia-l40s")
                                | ("g6", "nvidia-l4")
                        )
                        && matches!(
                            (family, size, cap.count),
                            (_, "2xlarge" | "4xlarge" | "8xlarge", 1)
                                | ("g6" | "g6e", "xlarge" | "16xlarge", 1)
                                | ("g7e", "12xlarge", 2)
                                | ("g6" | "g6e", "12xlarge", 4)
                                | (_, "24xlarge", 4)
                                | (_, "48xlarge", 8)
                        ) =>
                {
                    Gpu
                }
                _ => return Err(Error::Denied),
            }
        } else {
            let Spec::Endpoint(e) = spec else {
                return Err(Error::Denied);
            };
            if e.revision != image
                || e.accelerator.is_some()
                || scale.min != 0
                || !e.private_ingress
                || !e.private_egress
                || e.timeout_ms == 0
                || !(arm(e.architecture.as_str()) || x86(e.architecture.as_str()))
                || (!release && target != kind)
            {
                return Err(Error::Denied);
            }
            match (kind, &e.extension) {
                ("lambda", MicroVMExtension::Http | MicroVMExtension::Event)
                    if e.timeout_ms <= 900_000 =>
                {
                    Lambda
                }
                (
                    "fargate_spot",
                    MicroVMExtension::Http
                    | MicroVMExtension::Task {
                        interruptible: true,
                    },
                ) if !release => Spot,
                (
                    "ecs-service",
                    MicroVMExtension::Http
                    | MicroVMExtension::Task {
                        interruptible: true,
                    },
                ) if release => Spot,
                _ => return Err(Error::Denied),
            }
        };
        if !matches!(profile, Spot) && self.desired != 0 {
            return Err(Error::Denied);
        }
        if release {
            let name = self.previous.as_ref().ok_or(Error::Denied)?.name();
            let resource = match profile {
                Lambda => self.arn("lambda", &format!("function:{name}")),
                Spot => self.arn("ecs", &format!("service/default/{name}")),
                Anchor | Gpu => {
                    let id = self
                        .vm
                        .as_ref()
                        .and_then(|v| v.instance_id.as_ref())
                        .ok_or(Error::Denied)?;
                    if kind != "ec2" || !identifier(id, "i-") {
                        return Err(Error::Denied);
                    }
                    id.clone()
                }
            };
            if crate::opaque::hash(&resource).map_err(|_| Error::Denied)? != target {
                return Err(Error::Denied);
            }
        }
        Ok(profile)
    }
}
