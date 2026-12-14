use super::{ArcaAction, ProviderProvision, ProviderRelease, ProviderScale};
use arca_provider::{
    journal::Error,
    wire::{Digest, MicroVMExtension, ResourceKey, Spec},
};
use serde::Serialize;

/// The creation id fixes the resource name across revisions. The latest
/// operation and its original fence identify the version we intend to change.
#[derive(Clone, Serialize)]
pub struct Owner {
    pub created: Digest,
    pub external: Digest,
    pub fence: (u64, u64),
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
    pub reservation: String,
}

#[derive(Clone, Serialize)]
pub struct Vm {
    pub zone: String,
    pub machine: String,
    /// Exact project-local OCI host image, never a family.
    pub boot_image: String,
    pub persistent_state: bool,
    pub capacity: Option<Capacity>,
}

#[derive(Clone, Serialize)]
pub struct Intent {
    pub nonce: Digest,
    pub target: ResourceKey,
    pub image: String,
    pub subnet: String,
    pub vm: Option<Vm>,
    pub previous: Option<Owner>,
    pub public_ip: bool,
    pub nested: bool,
    pub kvm: bool,
}

fn digest(value: &impl Serialize) -> Result<Digest, Error> {
    Ok(Digest::of(
        &serde_json::to_vec(value).map_err(|_| Error::Denied)?,
    ))
}

fn label(s: &str) -> bool {
    s.len() <= 63
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Intent {
    pub fn op_id(&self) -> Result<Digest, Error> {
        digest(&("arca.gcp/v1", self))
    }

    /// Sign this digest with the independently trusted image attestor.
    pub fn attestation(&self) -> Result<Digest, Error> {
        digest(&(
            "arca.gcp/image/v1",
            &self.image,
            self.vm.as_ref().map(|vm| &vm.boot_image),
        ))
    }

    pub(super) fn region(&self) -> &str {
        let location = self.target.region.as_str();
        if self.target.kind.as_str() == "gce" {
            location.rsplit_once('-').map_or("", |(region, _)| region)
        } else {
            location
        }
    }

    pub(super) fn validate(
        &self,
        spec: &Spec,
        action: ArcaAction,
        fence: (u64, u64),
    ) -> Result<(), Error> {
        let region = self.region();
        if self.nested
            || self.kvm
            || self.public_ip
            || !label(region)
            || !label(self.target.scope.provider_account.as_str())
            || !label(&self.subnet)
        {
            return Err(Error::Denied);
        }
        match (&self.previous, action) {
            (None, ProviderProvision) => (),
            (Some(old), ProviderScale) if old.fence.0 <= fence.0 && old.fence.1 <= fence.1 => {}
            // The inventory lease has its own sequence. Check the approved
            // owner's fence against the live labels before deletion.
            (Some(old), ProviderRelease) if old.fence.0 > 0 && old.fence.1 > 0 => {}
            _ => return Err(Error::Denied),
        }
        let (repo, hash) = self.image.split_once("@sha256:").ok_or(Error::Denied)?;
        if !repo.contains('/')
            || !repo.split('/').all(|part| {
                part.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && part.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b)
                    })
            })
        {
            return Err(Error::Denied);
        }
        let image = Digest::from_hex(hash).map_err(|_| Error::Denied)?;
        let scale = spec.placement().scale;
        if scale.max == 0 || scale.min > scale.max || scale.concurrency == 0 {
            return Err(Error::Denied);
        }
        if let Some(vm) = &self.vm {
            let zone = vm
                .zone
                .strip_prefix(region)
                .and_then(|v| v.strip_prefix('-'));
            if !vm.persistent_state
                || scale.min == 0
                || action == ProviderScale
                || !zone.is_some_and(|s| s.len() == 1 && label(s))
                || !label(&vm.boot_image)
            {
                return Err(Error::Denied);
            }
        }
        // Release targets the inventory key, whose external id is the
        // digest of the observed name. Compute inventory is zonal.
        let kind = if action == ProviderRelease {
            let old = self.previous.as_ref().ok_or(Error::Denied)?;
            if self.target.external_id.as_str() != Digest::of(old.name().as_bytes()).to_hex() {
                return Err(Error::Denied);
            }
            match (self.target.kind.as_str(), &self.vm, spec) {
                ("cloud-run", None, Spec::Endpoint(e)) => {
                    if e.accelerator.is_some() {
                        "run-gpu"
                    } else {
                        "run-cpu"
                    }
                }
                ("gce", Some(vm), _) if self.target.region.as_str() == vm.zone => {
                    if vm.capacity.is_some() {
                        "regional-gpu"
                    } else if vm.machine.starts_with("c4a-") {
                        "c4a"
                    } else {
                        "e2"
                    }
                }
                _ => return Err(Error::Denied),
            }
        } else {
            self.target.kind.as_str()
        };
        let x86 = |arch: &str| matches!(arch, "amd64" | "x86_64");
        match (spec, &self.vm) {
            (Spec::Endpoint(e), vm)
                if e.revision == image
                    && x86(e.architecture.as_str())
                    && e.private_ingress
                    && e.private_egress
                    && e.timeout_ms > 0 =>
            {
                let gpu = e.accelerator.as_ref().map(|g| g.as_str());
                match (vm, kind, gpu) {
                    (None, "run-cpu", None)
                    | (None, "run-gpu", Some("nvidia-l4" | "nvidia-rtx-pro-6000"))
                        if scale.min == 0 && e.extension != MicroVMExtension::Machine =>
                    {
                        Ok(())
                    }
                    (Some(vm), "regional-gpu", Some(gpu))
                        if e.extension == MicroVMExtension::Machine =>
                    {
                        let cap = vm.capacity.as_ref().ok_or(Error::Denied)?;
                        if !label(&cap.reservation)
                            || cap.reservation.len() > 20
                            || cap.accelerator != gpu
                        {
                            return Err(Error::Denied);
                        }
                        match (vm.machine.as_str(), gpu, cap.count) {
                            ("g4-standard-48", "nvidia-rtx-pro-6000", 1)
                            | (
                                "g2-standard-4" | "g2-standard-8" | "g2-standard-12"
                                | "g2-standard-16" | "g2-standard-32",
                                "nvidia-l4",
                                1,
                            )
                            | ("g2-standard-24", "nvidia-l4", 2)
                            | ("g2-standard-48", "nvidia-l4", 4)
                            | ("g2-standard-96", "nvidia-l4", 8)
                            | ("a2-highgpu-1g", "nvidia-tesla-a100", 1)
                            | ("a2-highgpu-2g", "nvidia-tesla-a100", 2)
                            | ("a2-highgpu-4g", "nvidia-tesla-a100", 4)
                            | ("a2-highgpu-8g", "nvidia-tesla-a100", 8)
                            | ("a3-highgpu-8g", "nvidia-h100-80gb", 8) => Ok(()),
                            _ => Err(Error::Denied),
                        }
                    }
                    _ => Err(Error::Denied),
                }
            }
            (Spec::Host(h), Some(vm))
                if h.image == image
                    && h.persistent_state
                    && vm.capacity.is_none()
                    && h.cores > 0
                    && h.memory_mib > 0
                    && h.disk_gib > 0 =>
            {
                let arch = h.architecture.as_str();
                match (kind, vm.machine.as_str()) {
                    (
                        "e2",
                        "e2-micro" | "e2-small" | "e2-medium" | "e2-standard-2" | "e2-standard-4"
                        | "e2-standard-8" | "e2-standard-16" | "e2-standard-32",
                    ) if x86(arch) => Ok(()),
                    (
                        "c4a",
                        "c4a-standard-1" | "c4a-standard-2" | "c4a-standard-4" | "c4a-standard-8"
                        | "c4a-standard-16" | "c4a-standard-32" | "c4a-standard-48"
                        | "c4a-standard-64" | "c4a-standard-72",
                    ) if matches!(arch, "arm64" | "aarch64") => Ok(()),
                    _ => Err(Error::Denied),
                }
            }
            _ => Err(Error::Denied),
        }
    }
}
