//! Leased inference backends, registered through the loopback control listener.
use super::*;
use crate::{
    budget::Time,
    config::{endpoint as valid_endpoint, names_credential, valid_id},
};
use arca_provider::{
    compute_profile::{BackendPosture, PlacementError, effective_custody},
    policy::Connector,
    wire::{Country, DataTier},
};
use chrono::TimeDelta;
use reqwest::Url;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const MAX_SLOTS: usize = 64;
const MAX_MODELS: usize = 16;
const MAX_TAGS: usize = 16;
const MAX_NAME: usize = 128;
const MAX_ENDPOINT: usize = 512;
const MAX_WEIGHT: u32 = 100;
const MAX_LEASE_TTL_S: u64 = 3600;

pub(super) const FLOOR_ID: &str = "tier0";
pub(super) const PROVIDER: &str = "dynamic";

/// The inference request that verifies each registered model.
#[derive(Clone, Copy, Default, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Check {
    #[default]
    Chat,
    Embeddings,
    // Model discovery only, for backends without a cheap inference probe.
    Models,
}

fn default_weight() -> u32 {
    1
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    slot_id: String,
    endpoint: String,
    models: Vec<String>,
    tier: BackendTier,
    connector: Option<Connector>,
    custody: Option<DataTier>,
    country: Option<Country>,
    #[serde(default)]
    dpa_verified: bool,
    lease_ttl_s: u64,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default = "default_weight")]
    weight: u32,
    #[serde(default)]
    canary: Check,
}

fn names_valid(names: &[String], max: usize) -> bool {
    names.len() <= max
        && names.iter().collect::<BTreeSet<_>>().len() == names.len()
        && names.iter().all(|name| {
            !name.is_empty() && name.len() <= MAX_NAME && name.bytes().all(|b| b.is_ascii_graphic())
        })
}

// A request sent back to this gateway would be routed here again without end.
fn loops_back(url: &Url, listeners: impl Iterator<Item = SocketAddr>) -> bool {
    let host = url.host_str().unwrap_or_default();
    let localhost = host.trim_end_matches('.').eq_ignore_ascii_case("localhost");
    let ip = if localhost {
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else {
        host.trim_matches(['[', ']']).parse::<IpAddr>().ok()
    };
    let Some(ip) = ip.map(|ip| ip.to_canonical()) else {
        return false;
    };
    let local = ip.is_loopback() || ip.is_unspecified();
    listeners
        .filter(|at| Some(at.port()) == url.port_or_known_default())
        .any(|at| {
            let bound = at.ip().to_canonical();
            bound == ip
                || (localhost && bound.is_loopback())
                || (local && (bound.is_unspecified() || ip.is_unspecified()))
        })
}

impl Registration {
    fn validate(&self) -> Result<(Url, BackendPosture)> {
        let connector = self
            .connector
            .unwrap_or(if self.tier == BackendTier::Tier0_5 {
                Connector::Notebook
            } else {
                Connector::RentalGpu
            });
        let claimed_custody = self.custody.unwrap_or(DataTier::SyntheticOnly);
        effective_custody(connector, claimed_custody, self.dpa_verified)
            .map_err(PlacementError::message)?;
        let posture = BackendPosture {
            connector,
            claimed_custody,
            country: self.country.clone(),
            tier: self.tier,
            dpa_verified: self.dpa_verified,
        };
        if !valid_id(&self.slot_id) {
            return Err("invalid slot_id");
        }
        if self.models.is_empty() || !names_valid(&self.models, MAX_MODELS) {
            return Err("invalid models");
        }
        if !names_valid(&self.tags, MAX_TAGS) || self.tags.iter().any(|t| names_credential(t)) {
            return Err("invalid tags");
        }
        if self.lease_ttl_s == 0 {
            return Err("invalid lease_ttl_s");
        }
        if !(1..=MAX_WEIGHT).contains(&self.weight) {
            return Err("invalid weight");
        }
        // The URL parser silently strips some control characters and spaces.
        if self.endpoint.len() > MAX_ENDPOINT
            || !self.endpoint.bytes().all(|b| b.is_ascii_graphic())
            || valid_endpoint(&self.endpoint, false, false).is_err()
        {
            return Err("invalid endpoint");
        }
        let url = Url::parse(&self.endpoint)
            .ok()
            .filter(|url| url.port() != Some(0))
            .ok_or("invalid endpoint")?;
        Ok((url, posture))
    }
}

struct Registered {
    slot: Registration,
    posture: BackendPosture,
    origin: String,
    epoch: u64,
    expires: Instant,
    expires_utc: Time,
    canary: Canary,
    // Each proxied stream holds one clone.
    streams: Arc<()>,
}

impl Registered {
    fn live(&self) -> bool {
        self.expires > Instant::now()
    }
    fn active_streams(&self) -> usize {
        Arc::strong_count(&self.streams) - 1
    }
    fn id(&self) -> BackendId {
        BackendId::Registered(self.slot.slot_id.clone())
    }
    fn telemetry(&self, s: &State) -> Value {
        let mut v = json!({
            "slot_id": self.slot.slot_id,
            "source": "dynamic",
            "tier": self.posture.tier,
            "connector": self.posture.connector,
            "custody": self.posture.claimed_custody,
            "country": self.posture.country,
            "tripped_until_utc": s.tripped_until(&self.id()).map(|t| t.to_rfc3339()),
            "models": self.slot.models,
            "healthy": self.canary.passing(),
            "lease_expires_utc": self.expires_utc.to_rfc3339(),
            "active_streams": self.active_streams(),
            // The registering service owns the rental and its price.
            "estimated_dph_usd": null,
        });
        self.canary.describe(&mut v);
        v
    }
    fn describe(&self, s: &State) -> Value {
        let mut v = self.telemetry(s);
        v["endpoint"] = json!(self.origin);
        v["lease_ttl_s"] = json!(self.slot.lease_ttl_s);
        v["tags"] = json!(self.slot.tags);
        v["weight"] = json!(self.slot.weight);
        v["canary"] = json!(self.slot.canary);
        v
    }
}

pub(crate) struct Route {
    pub id: BackendId,
    pub tier: BackendTier,
    pub endpoint: String,
    stream: Arc<()>,
}

pub(super) struct Probe {
    pub slot_id: String,
    pub endpoint: String,
    pub models: Vec<String>,
    pub check: Check,
    epoch: u64,
}

#[derive(Default)]
pub(super) struct Registry {
    slots: BTreeMap<String, Registered>,
    epoch: u64,
}

impl Registry {
    pub fn owns(&self, model: &str) -> bool {
        self.slots
            .values()
            .any(|r| r.live() && r.slot.models.iter().any(|m| m == model))
    }
    pub fn current(&self, route: &Route) -> bool {
        let BackendId::Registered(id) = &route.id else {
            return false;
        };
        self.slots
            .get(id)
            .is_some_and(|r| Arc::ptr_eq(&r.streams, &route.stream))
    }
    /// Prefer the lowest tier, then the least loaded slot relative to its weight.
    fn pick(&self, model: &str, eligible: impl Fn(&Registered) -> bool) -> Option<Route> {
        self.slots
            .values()
            .filter(|r| r.live() && r.canary.passing() && eligible(r))
            .filter(|r| r.slot.models.iter().any(|m| m == model))
            .min_by(|a, b| {
                let load = |r: &Registered, other: &Registered| {
                    (r.active_streams() as u128 + 1) * u128::from(other.slot.weight)
                };
                a.slot
                    .tier
                    .cmp(&b.slot.tier)
                    .then_with(|| load(a, b).cmp(&load(b, a)))
            })
            .map(|r| Route {
                id: r.id(),
                tier: r.posture.tier,
                endpoint: r.slot.endpoint.clone(),
                stream: Arc::clone(&r.streams),
            })
    }
    pub fn active_streams(&self) -> usize {
        self.slots.values().map(Registered::active_streams).sum()
    }
    pub fn due(&mut self) -> impl Iterator<Item = Probe> {
        self.slots.values_mut().filter_map(|r| {
            r.canary.claim().then(|| Probe {
                slot_id: r.slot.slot_id.clone(),
                endpoint: r.slot.endpoint.clone(),
                models: r.slot.models.clone(),
                check: r.slot.canary,
                epoch: r.epoch,
            })
        })
    }
    pub fn canary(&mut self, probe: &Probe) -> Option<&mut Canary> {
        self.slots
            .get_mut(&probe.slot_id)
            .filter(|r| r.epoch == probe.epoch && r.live())
            .map(|r| &mut r.canary)
    }
}

impl State {
    fn allows_registered(&self, profile: Option<&ComputeProfile>, r: &Registered) -> bool {
        profile.is_none_or(|p| {
            evaluate_placement(p, &r.posture).is_ok() && self.tripped_until(&r.id()).is_none()
        })
    }

    pub(super) fn pick_registered(
        &self,
        model: &str,
        profile: Option<&ComputeProfile>,
        excluded: &HashSet<BackendId>,
    ) -> Option<Route> {
        self.registry.pick(model, |r| {
            self.allows_registered(profile, r) && !excluded.contains(&r.id())
        })
    }

    pub(super) fn slot_event(&mut self, event: &str, provider: &str, id: &str, failures: u32) {
        let at = self.clock().to_rfc3339();
        self.publish(json!({
            "event": event, "provider": provider, "instance_id": id, "slot_id": id,
            "consecutive_failures": failures, "timestamp_utc": at,
        }));
    }

    pub(super) fn expire_registrations(&mut self) {
        let expired: Vec<_> = self
            .registry
            .slots
            .extract_if(.., |_, r| !r.live())
            .collect();
        for (id, r) in expired {
            self.breakers.remove(&r.id());
            self.slot_event("slot_lease_expired", PROVIDER, &id, r.canary.failures());
        }
    }
}

pub(crate) enum RegistryError {
    Invalid(&'static str),
    Conflict(&'static str),
}

impl Fabric {
    /// Add a slot or renew its lease. A new slot, and one whose endpoint or models
    /// changed, stays out of routing until a canary passes.
    pub fn register(
        &self,
        mut slot: Registration,
    ) -> std::result::Result<(bool, Value), RegistryError> {
        let (url, posture) = slot.validate().map_err(RegistryError::Invalid)?;
        let listeners = std::iter::once(self.cfg.listen)
            .chain(self.cfg.admin_listen)
            .chain(self.cfg.profile_listeners.iter().map(|pl| pl.listen));
        if loops_back(&url, listeners) {
            return Err(RegistryError::Invalid("endpoint is this gateway"));
        }
        if slot.slot_id == FLOOR_ID
            || std::iter::once(&self.cfg.tier1)
                .chain(self.cfg.fallback.iter())
                .any(|s| s.instance_id == slot.slot_id)
        {
            return Err(RegistryError::Conflict("slot_id belongs to a static slot"));
        }
        slot.lease_ttl_s = slot.lease_ttl_s.min(MAX_LEASE_TTL_S);
        let mut guard = self.lock();
        let s = &mut *guard;
        s.expire_registrations();
        let expires = Instant::now() + Duration::from_secs(slot.lease_ttl_s);
        let expires_utc = s.clock() + TimeDelta::seconds(slot.lease_ttl_s as i64);
        let id = slot.slot_id.clone();
        if let Some(r) = s.registry.slots.get_mut(&id)
            && (&r.slot.endpoint, &r.slot.models, r.slot.canary)
                == (&slot.endpoint, &slot.models, slot.canary)
        {
            r.posture = posture;
            r.slot = slot;
            r.expires = expires;
            r.expires_utc = expires_utc;
            return Ok((false, s.registry.slots[&id].describe(s)));
        }
        let created = !s.registry.slots.contains_key(&slot.slot_id);
        if created && s.registry.slots.len() >= MAX_SLOTS {
            return Err(RegistryError::Conflict("slot registry is full"));
        }
        s.registry.epoch += 1;
        let registered = Registered {
            posture,
            origin: url.origin().ascii_serialization(),
            epoch: s.registry.epoch,
            expires,
            expires_utc,
            canary: Canary::default(),
            streams: Arc::default(),
            slot,
        };
        s.breakers.remove(&registered.id());
        let described = registered.describe(s);
        s.registry.slots.insert(id, registered);
        self.registered.notify_one();
        Ok((created, described))
    }

    pub fn deregister(&self, id: &str) -> bool {
        let mut s = self.lock();
        s.expire_registrations();
        s.breakers.remove(&BackendId::Registered(id.to_owned()));
        s.registry.slots.remove(id).is_some()
    }

    pub fn registrations(&self) -> Value {
        let s = self.lock();
        let slots = s.registry.slots.values().filter(|r| r.live());
        json!({"slots": slots.map(|r| r.describe(&s)).collect::<Vec<_>>()})
    }

    /// Models that a healthy backend can serve now.
    #[cfg(test)]
    pub fn models(&self) -> BTreeSet<String> {
        self.models_for_profile(None)
    }

    pub fn models_for_profile(&self, profile: Option<&ComputeProfile>) -> BTreeSet<String> {
        let s = self.lock();
        let floor = s
            .floor_available()
            .then_some((&self.cfg.tier0, BackendTier::Tier0));
        let burst = (0..s.rentals.len())
            .filter(|idx| s.burst_available(*idx))
            .map(|idx| (self.slot(idx), burst_tier(idx)));
        let registered = s
            .registry
            .slots
            .values()
            .filter(|r| r.live() && r.canary.passing() && s.allows_registered(profile, r))
            .flat_map(|r| &r.slot.models);
        floor
            .into_iter()
            .chain(burst)
            .filter(|(slot, tier)| s.allows_static(profile, slot, *tier))
            .flat_map(|(slot, _)| slot.declared_models())
            .chain(registered.map(String::as_str))
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn slot_telemetry(&self, s: &State) -> Vec<Value> {
        let posture = self.cfg.tier0.posture(BackendTier::Tier0);
        let mut floor = json!({
            "slot_id": FLOOR_ID,
            "source": "static",
            "tier": posture.tier,
            "connector": posture.connector,
            "custody": posture.claimed_custody,
            "country": posture.country,
            "tripped_until_utc": s.tripped_until(&BackendId::Static(posture.tier)).map(|t| t.to_rfc3339()),
            "models": self.cfg.tier0.declared_models(),
            "healthy": s.floor_available(),
            "lease_expires_utc": null,
            "active_streams": s.floor_streams,
            "estimated_dph_usd": 0.0,
        });
        s.floor_canary.describe(&mut floor);
        let burst = s.rentals.iter().enumerate().map(|(idx, r)| {
            let slot = self.slot(idx);
            let expires = r.meter.lease.map(|at| {
                let ttl = TimeDelta::seconds(slot.lease_ttl(&self.cfg.policy) as i64);
                (at + ttl).to_rfc3339()
            });
            let posture = slot.posture(burst_tier(idx));
            let mut v = json!({
                "slot_id": r.slot_id,
                "source": "static",
                "tier": posture.tier,
                "connector": posture.connector,
                "custody": posture.claimed_custody,
                "country": posture.country,
                "tripped_until_utc": s.tripped_until(&BackendId::Static(posture.tier)).map(|t| t.to_rfc3339()),
                "models": slot.declared_models(),
                "healthy": s.burst_available(idx),
                "lease_expires_utc": expires,
                "active_streams": r.active_streams,
                "estimated_dph_usd": if r.billable { r.hourly() } else { 0.0 },
                "alert": r.alert,
            });
            r.canary.describe(&mut v);
            v
        });
        std::iter::once(floor)
            .chain(burst)
            .chain(
                s.registry
                    .slots
                    .values()
                    .filter(|r| r.live())
                    .map(|r| r.telemetry(s)),
            )
            .collect()
    }
}
