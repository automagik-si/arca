//! Leased inference backends, registered through the loopback control listener.
use super::*;
use crate::{
    budget::Time,
    config::{endpoint as valid_endpoint, names_credential, valid_id},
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

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Tier {
    Tier0,
    Tier1,
    Fallback,
}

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
    tier: Tier,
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
    let ip = if host.eq_ignore_ascii_case("localhost") {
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
        .any(|at| at.ip() == ip || (local && (at.ip().is_unspecified() || ip.is_unspecified())))
}

impl Registration {
    fn validate(&self) -> Result<Url> {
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
        Url::parse(&self.endpoint)
            .ok()
            .filter(|url| url.port() != Some(0))
            .ok_or("invalid endpoint")
    }
}

struct Registered {
    slot: Registration,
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
    fn telemetry(&self) -> Value {
        let mut v = json!({
            "slot_id": self.slot.slot_id,
            "source": "dynamic",
            "tier": self.slot.tier,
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
    fn describe(&self) -> Value {
        let mut v = self.telemetry();
        v["endpoint"] = json!(self.origin);
        v["lease_ttl_s"] = json!(self.slot.lease_ttl_s);
        v["tags"] = json!(self.slot.tags);
        v["weight"] = json!(self.slot.weight);
        v["canary"] = json!(self.slot.canary);
        v
    }
}

pub(crate) struct Route {
    pub endpoint: String,
    _stream: Arc<()>,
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
    fn serving(&self, model: &str) -> impl Iterator<Item = &Registered> {
        self.slots
            .values()
            .filter(move |r| r.live() && r.slot.models.iter().any(|m| m == model))
    }
    pub fn owns(&self, model: &str) -> bool {
        self.serving(model).next().is_some()
    }
    /// Prefer the lowest tier, then the least loaded slot relative to its weight.
    pub fn pick(&self, model: &str) -> Option<Route> {
        self.serving(model)
            .filter(|r| r.canary.passing())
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
                endpoint: r.slot.endpoint.clone(),
                _stream: Arc::clone(&r.streams),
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
        let url = slot.validate().map_err(RegistryError::Invalid)?;
        let listeners = std::iter::once(self.cfg.listen).chain(self.cfg.admin_listen);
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
        if let Some(r) = s.registry.slots.get_mut(&slot.slot_id)
            && (&r.slot.endpoint, &r.slot.models, r.slot.canary)
                == (&slot.endpoint, &slot.models, slot.canary)
        {
            r.slot = slot;
            r.expires = expires;
            r.expires_utc = expires_utc;
            return Ok((false, r.describe()));
        }
        let created = !s.registry.slots.contains_key(&slot.slot_id);
        if created && s.registry.slots.len() >= MAX_SLOTS {
            return Err(RegistryError::Conflict("slot registry is full"));
        }
        s.registry.epoch += 1;
        let registered = Registered {
            origin: url.origin().ascii_serialization(),
            epoch: s.registry.epoch,
            expires,
            expires_utc,
            canary: Canary::default(),
            streams: Arc::default(),
            slot,
        };
        let described = registered.describe();
        s.registry
            .slots
            .insert(registered.slot.slot_id.clone(), registered);
        self.registered.notify_one();
        Ok((created, described))
    }

    pub fn deregister(&self, id: &str) -> bool {
        let mut s = self.lock();
        s.expire_registrations();
        s.registry.slots.remove(id).is_some()
    }

    pub fn registrations(&self) -> Value {
        let s = self.lock();
        let slots = s.registry.slots.values().filter(|r| r.live());
        json!({"slots": slots.map(Registered::describe).collect::<Vec<_>>()})
    }

    /// Models that a healthy backend can serve now.
    pub fn models(&self) -> BTreeSet<String> {
        let s = self.lock();
        let floor = s.floor_available().then_some(&self.cfg.tier0);
        let burst = (0..s.rentals.len())
            .filter(|idx| *idx == s.selected && s.burst_available(*idx))
            .map(|idx| self.slot(idx));
        let registered = s
            .registry
            .slots
            .values()
            .filter(|r| r.live() && r.canary.passing())
            .flat_map(|r| &r.slot.models);
        floor
            .into_iter()
            .chain(burst)
            .filter_map(|slot| slot.model.as_ref())
            .chain(registered)
            .cloned()
            .collect()
    }

    pub(super) fn slot_telemetry(&self, s: &State) -> Vec<Value> {
        let mut floor = json!({
            "slot_id": FLOOR_ID,
            "source": "static",
            "tier": Tier::Tier0,
            "models": self.cfg.tier0.model.as_slice(),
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
            let mut v = json!({
                "slot_id": r.slot_id,
                "source": "static",
                "tier": if idx == 0 { Tier::Tier1 } else { Tier::Fallback },
                "models": slot.model.as_slice(),
                "healthy": s.burst_available(idx),
                "lease_expires_utc": expires,
                "active_streams": r.active_streams,
                "estimated_dph_usd": if r.billable { r.rate } else { 0.0 },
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
                    .map(Registered::telemetry),
            )
            .collect()
    }
}
