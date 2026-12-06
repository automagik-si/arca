//! PostgreSQL failover plans for an HA replication group.
//!
//! The caller serializes each group's changes, verifies the physical fence,
//! and durably records an accepted epoch before dispatching its action. It
//! must use a current witness grant and keep the fenced peer stopped until
//! it can rejoin safely. The witness signature authenticates the requested
//! fence target, while fence confirmation comes from the fencing mechanism.

#![forbid(unsafe_code)]

use std::{collections::BTreeSet, fmt, net::IpAddr, time::Duration};

use arca_witness::{SignedLease, VerifyError, verify_lease};

const PGDATA: &str = "/var/lib/autopg/data/pgdata";
const RELOAD: &str = "SELECT pg_reload_conf();";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Lease(VerifyError),
    LeaseTime,
    StaleEpoch,
    WrongHolder,
    WrongGroup,
    WrongFenceTarget,
    FenceUnconfirmed,
    InvalidFailoverTimeout,
    InvalidStandbyName,
    DuplicateStandbyName,
    InvalidPgDogHost,
    InvalidPgDogPort,
    InvalidPgDogDatabase,
    InvalidPgDogPoolSize,
    MissingPgDogReplica,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lease(error) => return error.fmt(f),
            Self::LeaseTime => "lease is outside its validity window",
            Self::StaleEpoch => "lease epoch must exceed the last observed epoch",
            Self::WrongHolder => "lease belongs to another node",
            Self::WrongGroup => "lease belongs to another replication group",
            Self::WrongFenceTarget => "lease names a different fence target",
            Self::FenceUnconfirmed => "the peer fence has not been confirmed",
            Self::InvalidFailoverTimeout => "failover timeout must be at least one second",
            Self::InvalidStandbyName => "invalid standby application name",
            Self::DuplicateStandbyName => "duplicate standby application name",
            Self::InvalidPgDogHost => "invalid PgDog backend host",
            Self::InvalidPgDogPort => "invalid PgDog backend port",
            Self::InvalidPgDogDatabase => "invalid PgDog database name",
            Self::InvalidPgDogPoolSize => "PgDog pool size must be in 1..=1000",
            Self::MissingPgDogReplica => "PgDog requires at least one read replica",
        })
    }
}

impl std::error::Error for Error {}

/// Trusted group identity and the pinned Ed25519 public key as a witness node ID.
pub struct PromotionPolicy<'a> {
    pub witness_node_id: &'a str,
    pub cluster_id: &'a str,
    pub resource_id: &'a str,
    pub this_node_id: &'a str,
}

/// The lease and local observations at planning time. Set `fence_confirmed`
/// only after verifying the fence for the specific peer in the lease.
#[derive(Clone, Copy)]
pub struct FencedLease<'a> {
    pub lease: &'a SignedLease,
    pub now_ms: u64,
    pub last_observed_epoch: u64,
    pub fence_confirmed: bool,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct PromotePlan {
    epoch: u64,
}

impl PromotePlan {
    pub fn command(&self) -> [&'static str; 4] {
        ["pg_ctl", "promote", "-D", PGDATA]
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl PromotionPolicy<'_> {
    pub fn verify_and_plan_promote(
        &self,
        prior_primary_node_id: &str,
        proof: FencedLease<'_>,
    ) -> Result<PromotePlan, Error> {
        let epoch = self.verify_fenced_lease(prior_primary_node_id, proof)?;
        Ok(PromotePlan { epoch })
    }

    fn verify_fenced_lease(&self, target: &str, proof: FencedLease<'_>) -> Result<u64, Error> {
        let lease = proof.lease;
        verify_lease(self.witness_node_id, lease).map_err(Error::Lease)?;
        let expires = lease
            .issued_at_ms
            .checked_add(lease.ttl_ms)
            .ok_or(Error::LeaseTime)?;
        if !(lease.issued_at_ms..expires).contains(&proof.now_ms) {
            return Err(Error::LeaseTime);
        }
        if lease.epoch <= proof.last_observed_epoch {
            return Err(Error::StaleEpoch);
        }
        if lease.holder_node_id != self.this_node_id {
            return Err(Error::WrongHolder);
        }
        if lease.cluster_id != self.cluster_id || lease.resource_id != self.resource_id {
            return Err(Error::WrongGroup);
        }
        if lease.fence_target_node_id.as_deref() != Some(target) {
            return Err(Error::WrongFenceTarget);
        }
        if !proof.fence_confirmed {
            return Err(Error::FenceUnconfirmed);
        }
        Ok(lease.epoch)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SynchronousCommit {
    #[default]
    RemoteWrite,
    On,
    RemoteApply,
}

impl SynchronousCommit {
    pub const fn as_postgres_setting(self) -> &'static str {
        match self {
            Self::RemoteWrite => "remote_write",
            Self::On => "on",
            Self::RemoteApply => "remote_apply",
        }
    }
}

pub struct StandbyFailoverController {
    failover_timeout: Duration,
    synchronous_commit: SynchronousCommit,
}

impl Default for StandbyFailoverController {
    fn default() -> Self {
        Self {
            failover_timeout: Duration::from_secs(15),
            synchronous_commit: SynchronousCommit::default(),
        }
    }
}

/// The caller derives the name-to-node binding from the group's topology.
pub struct OfflineStandby<'a> {
    pub node_id: &'a str,
    pub application_name: &'a str,
    pub offline_for: Duration,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct StandbyReleasePlan {
    epoch: u64,
    /// Execute in order as separate commands outside a transaction.
    pub statements: [String; 2],
}

impl StandbyReleasePlan {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct StandbyRestorePlan {
    /// Execute in order as separate commands outside a transaction.
    pub statements: [String; 2],
}

impl StandbyFailoverController {
    pub fn new(
        failover_timeout: Duration,
        synchronous_commit: SynchronousCommit,
    ) -> Result<Self, Error> {
        if failover_timeout < Duration::from_secs(1) {
            return Err(Error::InvalidFailoverTimeout);
        }
        Ok(Self {
            failover_timeout,
            synchronous_commit,
        })
    }

    pub fn synchronous_commit(&self) -> SynchronousCommit {
        self.synchronous_commit
    }

    /// Release only the named standby. Other configured standbys remain
    /// eligible until their own fence is verified.
    pub fn plan_standby_release(
        &self,
        policy: &PromotionPolicy<'_>,
        proof: FencedLease<'_>,
        standby: OfflineStandby<'_>,
        current_names: &[&str],
    ) -> Result<Option<StandbyReleasePlan>, Error> {
        validate_names(current_names.iter().copied())?;
        validate_standby_name(standby.application_name)?;
        if standby.offline_for < self.failover_timeout
            || !current_names.contains(&standby.application_name)
        {
            return Ok(None);
        }
        let epoch = policy.verify_fenced_lease(standby.node_id, proof)?;
        let remaining = current_names
            .iter()
            .copied()
            .filter(|name| *name != standby.application_name);
        Ok(Some(StandbyReleasePlan {
            epoch,
            statements: standby_statements(remaining),
        }))
    }

    /// Restore a rejoined standby after it is streaming and the observed lag
    /// (in bytes) meets the caller's threshold. Unknown lag never qualifies.
    pub fn plan_standby_restore(
        &self,
        current_names: &[&str],
        application_name: &str,
        streaming: bool,
        lag_bytes: Option<u64>,
        lag_threshold_bytes: u64,
    ) -> Result<Option<StandbyRestorePlan>, Error> {
        validate_names(current_names.iter().copied())?;
        validate_standby_name(application_name)?;
        if !streaming
            || lag_bytes.is_none_or(|lag| lag > lag_threshold_bytes)
            || current_names.contains(&application_name)
        {
            return Ok(None);
        }
        Ok(Some(StandbyRestorePlan {
            statements: standby_statements(current_names.iter().copied().chain([application_name])),
        }))
    }
}

fn validate_standby_name(name: &str) -> Result<(), Error> {
    if (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(Error::InvalidStandbyName)
    }
}

fn validate_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for name in names {
        validate_standby_name(name)?;
        if !seen.insert(name) {
            return Err(Error::DuplicateStandbyName);
        }
    }
    Ok(())
}

fn standby_statements<'a>(names: impl IntoIterator<Item = &'a str>) -> [String; 2] {
    // Quoting keeps hyphens, digits and PostgreSQL keywords unambiguous.
    let names = names
        .into_iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(",");
    let alter = if names.is_empty() {
        "ALTER SYSTEM RESET synchronous_standby_names;".to_owned()
    } else {
        format!("ALTER SYSTEM SET synchronous_standby_names = '{names}';")
    };
    [alter, RELOAD.to_owned()]
}

pub struct PgDogBackend<'a> {
    pub host: &'a str,
    pub port: Option<u16>,
}

pub struct PgDogConfig<'a> {
    /// Unset or false leaves direct database links in use.
    pub pgdog: Option<bool>,
    pub primary: PgDogBackend<'a>,
    pub replicas: &'a [PgDogBackend<'a>],
    pub database: &'a str,
    pub pool_size: u16,
}

impl PgDogConfig<'_> {
    /// Render pgdog.toml when enabled. PgDog's separate users.toml is supplied
    /// by the operator using the service's credentials.
    pub fn render(&self) -> Result<Option<String>, Error> {
        use std::fmt::Write as _;

        if self.pgdog != Some(true) {
            return Ok(None);
        }
        if !(1..=63).contains(&self.database.len())
            || !self
                .database
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(Error::InvalidPgDogDatabase);
        }
        if !(1..=1000).contains(&self.pool_size) {
            return Err(Error::InvalidPgDogPoolSize);
        }
        if self.replicas.is_empty() {
            return Err(Error::MissingPgDogReplica);
        }

        let mut toml = format!(
            "[general]\nport = 5432\ndefault_pool_size = {}\nread_write_strategy = \"conservative\"\nread_write_split = \"exclude_primary\"\n",
            self.pool_size
        );
        let backends = std::iter::once((&self.primary, "primary", 5432)).chain(
            self.replicas
                .iter()
                .map(|backend| (backend, "replica", 5433)),
        );
        for (backend, role, default_port) in backends {
            if !valid_host(backend.host) {
                return Err(Error::InvalidPgDogHost);
            }
            let port = backend.port.unwrap_or(default_port);
            if port == 0 {
                return Err(Error::InvalidPgDogPort);
            }
            write!(
                toml,
                "\n[[databases]]\nname = \"{}\"\nhost = \"{}\"\nport = {port}\nrole = \"{role}\"\n",
                self.database, backend.host
            )
            .expect("writing to a String is infallible");
        }
        Ok(Some(toml))
    }
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && !host.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests;
