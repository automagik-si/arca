//! In-process fixtures for offline conformance.
use crate::{
    client::{Client, Clock, Transport},
    policy::VerifiedPolicy,
    registry::GrantBroker,
    wire::*,
};
use arca_plugin_host::rpc::Reply;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use tokio::sync::Mutex;

#[derive(Default)]
pub struct Mock {
    pub pages: BTreeMap<Option<Id>, Result<Page, Failure>>,
    pub observations: BTreeMap<ResourceKey, Observation>,
    pub quotes: Vec<Quote>,
    pub graph: Option<ServiceGraph>,
    pub progress: Option<Progress>,
}
pub type MockClient<B, C> = Client<Mock, B, C>;

impl<B: GrantBroker, C: Clock> MockClient<B, C> {
    pub fn new(
        mock: Mock,
        scope: Scope,
        policy: VerifiedPolicy,
        broker: B,
        clock: C,
    ) -> Result<Self, Failure> {
        let methods = policy.source(&scope)?.methods.clone();
        Ok(Self {
            transport: Mutex::new(Some(mock)),
            broker,
            clock,
            policy,
            scope,
            methods,
        })
    }
}

impl Transport for Mock {
    async fn exchange(
        &mut self,
        method: Method,
        params: Value,
        _deadline: Duration,
    ) -> Result<Reply<Value>, Failure> {
        let input = params["input"].clone();
        let value = match method {
            Method::Discover => {
                let q: PageQuery =
                    serde_json::from_value(input).map_err(|_| Failure::Incomplete)?;
                match self.pages.get(&q.cursor).ok_or(Failure::Incomplete)? {
                    Ok(page) => json!(page),
                    Err(e) => {
                        return Ok(Reply::Error {
                            code: -32000,
                            data: Some(json!(e)),
                        });
                    }
                }
            }
            Method::Observe | Method::CapacityObserve => {
                let key: ResourceKey =
                    serde_json::from_value(input).map_err(|_| Failure::Incomplete)?;
                json!(self.observations.get(&key).ok_or(Failure::Incomplete)?)
            }
            Method::Quote => json!(self.quotes),
            Method::Poll => json!(self.progress.as_ref().ok_or(Failure::Incomplete)?),
            Method::Inventory => json!(self.graph.as_ref().ok_or(Failure::Incomplete)?),
        };
        Ok(Reply::Result(value))
    }
}

/// Compare-only inventory. CPU and device claims use the same failure domain.
pub struct DedicatedHost {
    pub parent: ResourceKey,
    cores: u32,
    devices: BTreeSet<Id>,
    children: BTreeMap<Id, (u32, Option<Id>)>,
    present: bool,
}

impl DedicatedHost {
    pub fn new(
        parent: ResourceKey,
        country: &Country,
        approved: &[Country],
        cores: u32,
        devices: BTreeSet<Id>,
    ) -> Result<Self, Failure> {
        if !approved.contains(country) {
            return Err(Failure::PolicyDenied);
        }
        Ok(Self {
            parent,
            cores,
            devices,
            children: BTreeMap::new(),
            present: true,
        })
    }
    pub fn claim(&mut self, child: Id, cores: u32, gpu: Option<Id>) -> Result<(), Failure> {
        if !self.present || cores == 0 || cores > self.cores {
            return Err(Failure::NoCapacity);
        }
        if self.children.contains_key(&child)
            || gpu.as_ref().is_some_and(|g| !self.devices.remove(g))
        {
            return Err(Failure::Conflict);
        }
        self.cores -= cores;
        self.children.insert(child, (cores, gpu));
        Ok(())
    }
    pub fn active(&self, child: &Id) -> bool {
        self.children.contains_key(child)
    }
    pub fn drain(&mut self, child: &Id) -> Result<(), Failure> {
        let (cores, gpu) = self.children.remove(child).ok_or(Failure::Conflict)?;
        self.cores += cores;
        if let Some(gpu) = gpu {
            self.devices.insert(gpu);
        }
        Ok(())
    }
    pub fn can_release(&self) -> bool {
        self.present && self.children.is_empty()
    }
    pub fn lost(&mut self) {
        self.present = false;
        self.children.clear();
    }
}
