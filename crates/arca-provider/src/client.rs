//! A single authorization and validation path for both transports.
use crate::{
    policy::{VerifiedPolicy, exact},
    registry::GrantBroker,
    traits::{ComputeSourceV1, ManagedServiceV1, ProviderV1},
    wire::*,
};
use arca_plugin_host::{
    discovery::Verified,
    rpc::{Policy, Reply, Session},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::sync::Mutex;

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

pub struct Client<T, B, C> {
    pub(crate) transport: Mutex<Option<T>>,
    pub(crate) broker: B,
    pub(crate) clock: C,
    pub(crate) policy: VerifiedPolicy,
    pub(crate) scope: Scope,
    pub(crate) methods: Capabilities,
}

pub type StdioClient<B, C> = Client<Session, B, C>;

fn name(method: Method) -> String {
    serde_json::to_value(method)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

impl<B: GrantBroker, C: Clock> StdioClient<B, C> {
    /// For offline, unprivileged plugins only. Pin the sealed image before launch.
    pub async fn start(
        dir: &Path,
        work: &Path,
        scope: Scope,
        policy: VerifiedPolicy,
        broker: B,
        clock: C,
    ) -> Result<Self, Failure> {
        policy.valid_for(clock.now_ms())?;
        let source = policy.source(&scope)?;
        let plugin = Verified::<ProviderProtocol>::load(dir, source.plugin.as_str())
            .map_err(|_| Failure::Unsupported)?;
        if plugin.manifest.sha256 != source.image.to_hex() {
            return Err(Failure::PolicyDenied);
        }
        let declared = declared(&plugin.manifest).ok_or(Failure::Unsupported)?;
        let allowed: Capabilities = declared.intersection(&source.methods).copied().collect();
        let methods = allowed
            .iter()
            .copied()
            .map(name)
            .chain(["initialize".to_string()])
            .collect();
        let timeout = policy.valid_for(clock.now_ms())?.min(60_000);
        let mut session = Session::start(&plugin, work, 2 << 20, Policy::Strict { methods })
            .map_err(|_| Failure::Incomplete)?;
        let Reply::Result(init) = session
            .call::<Initialize>(
                "initialize",
                json!({"protocol":PROTOCOL,"schema":SCHEMA}),
                Duration::from_millis(timeout),
            )
            .await
            .map_err(|_| Failure::Incomplete)?
        else {
            return Err(Failure::Unsupported);
        };
        policy.valid_for(clock.now_ms())?;
        let negotiated = init.negotiate(&declared)?;
        let methods = allowed.intersection(&negotiated).copied().collect();
        Ok(Self {
            transport: Mutex::new(Some(session)),
            broker,
            clock,
            policy,
            scope,
            methods,
        })
    }
}

pub(crate) trait Transport: Send {
    fn exchange(
        &mut self,
        method: Method,
        params: Value,
        deadline: Duration,
    ) -> impl Future<Output = Result<Reply<Value>, Failure>> + Send;
}
impl Transport for Session {
    async fn exchange(
        &mut self,
        method: Method,
        params: Value,
        deadline: Duration,
    ) -> Result<Reply<Value>, Failure> {
        self.call(&name(method), params, deadline)
            .await
            .map_err(|_| Failure::Incomplete)
    }
}

impl<T, B: GrantBroker, C: Clock> Client<T, B, C> {
    async fn read<R: DeserializeOwned>(
        &self,
        c: &Context,
        method: Method,
        input: Value,
        valid: impl FnOnce(&R) -> bool,
    ) -> Result<R, Failure>
    where
        T: Transport,
    {
        if !self.methods.contains(&method) {
            return Err(Failure::Unsupported);
        }
        if c.scope != self.scope {
            return Err(Failure::PolicyDenied);
        }
        let mut slot = self.transport.lock().await;
        let now = self.clock.now_ms();
        let remaining = self.policy.remaining(c, now)?;
        if !self.broker.permits(c, method, now) {
            return Err(Failure::NeedsConsent);
        }
        let params =
            json!({"scope":c.scope,"purpose":c.purpose,"policy_rev":c.policy_rev,"input":input});
        // Taking the transport makes cancellation and malformed replies terminal.
        let mut transport = slot.take().ok_or(Failure::Incomplete)?;
        let answer = transport
            .exchange(method, params, Duration::from_millis(remaining.min(60_000)))
            .await?;
        let result = match answer {
            Reply::Result(value) if exact(&value) => {
                let value = serde_json::from_value(value).map_err(|_| Failure::Incomplete)?;
                if !valid(&value) {
                    return Err(Failure::PolicyDenied);
                }
                Ok(value)
            }
            Reply::Error { code: -32601, .. } => Err(Failure::Unsupported),
            Reply::Error {
                code: -32000,
                data: Some(data),
            } if exact(&data) => {
                Err(serde_json::from_value::<Failure>(data).map_err(|_| Failure::Incomplete)?)
            }
            _ => return Err(Failure::Incomplete),
        };
        *slot = Some(transport);
        self.policy.remaining(c, self.clock.now_ms())?;
        result
    }
}

impl<T: Transport, B: GrantBroker, C: Clock> ProviderV1 for Client<T, B, C> {
    fn capabilities(&self) -> Capabilities {
        self.methods.clone()
    }
    async fn discover(&self, c: &Context, q: PageQuery) -> Result<Page, Failure> {
        self.read(c, Method::Discover, json!(q), |p: &Page| {
            p.resources.iter().all(|o| o.in_scope(&c.scope))
        })
        .await
    }
    async fn observe(&self, c: &Context, key: ResourceKey) -> Result<Observation, Failure> {
        if key.scope != c.scope {
            return Err(Failure::PolicyDenied);
        }
        let method = if self.methods.contains(&Method::Observe) {
            Method::Observe
        } else {
            Method::CapacityObserve
        };
        self.read(c, method, json!(key), |o: &Observation| {
            o.key == key && o.in_scope(&c.scope)
        })
        .await
    }
    async fn poll(&self, c: &Context, id: OpId) -> Result<Progress, Failure> {
        self.read(c, Method::Poll, json!(id), |p: &Progress| p.operation == id)
            .await
    }
}

impl From<EndpointSpec> for Spec {
    fn from(s: EndpointSpec) -> Self {
        Self::Endpoint(s)
    }
}
impl From<HostSpec> for Spec {
    fn from(s: HostSpec) -> Self {
        Self::Host(s)
    }
}

impl<T: Transport, B: GrantBroker, C: Clock, S: Clone + Into<Spec> + Send + Sync> ComputeSourceV1<S>
    for Client<T, B, C>
{
    async fn quote(&self, c: &Context, spec: &S) -> Result<Vec<Quote>, Failure> {
        let spec = spec.clone().into();
        if self.policy.spec() != &spec {
            return Err(Failure::PolicyDenied);
        }
        let digest = spec.digest()?;
        self.read(
            c,
            Method::Quote,
            json!({"spec":spec,"digest":digest}),
            |offers: &Vec<Quote>| {
                offers
                    .iter()
                    .all(|q| q.key.scope == c.scope && q.spec == digest)
            },
        )
        .await
    }
}

impl<T: Transport, B: GrantBroker, C: Clock> ManagedServiceV1 for Client<T, B, C> {
    async fn inventory(&self, c: &Context, key: ResourceKey) -> Result<ServiceGraph, Failure> {
        if key.scope != c.scope {
            return Err(Failure::PolicyDenied);
        }
        self.read(c, Method::Inventory, json!(key), |g: &ServiceGraph| {
            g.root == key && g.in_scope(&c.scope)
        })
        .await
    }
}
