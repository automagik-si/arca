//! Static views of the read-only protocol.
use crate::wire::*;

/// There is no constructor or deserializer for write authority in v1.
pub enum Authorized {}

pub trait ProviderV1: Send + Sync {
    fn capabilities(&self) -> Capabilities;
    fn discover(
        &self,
        c: &Context,
        q: PageQuery,
    ) -> impl Future<Output = Result<Page, Failure>> + Send;
    fn observe(
        &self,
        c: &Context,
        key: ResourceKey,
    ) -> impl Future<Output = Result<Observation, Failure>> + Send;
    fn poll(&self, c: &Context, id: OpId)
    -> impl Future<Output = Result<Progress, Failure>> + Send;
}

pub trait ComputeSourceV1<S: Send + Sync>: ProviderV1 {
    fn quote(
        &self,
        c: &Context,
        spec: &S,
    ) -> impl Future<Output = Result<Vec<Quote>, Failure>> + Send;
    fn ensure(&self, a: Authorized) -> ! {
        match a {}
    }
    fn scale(&self, a: Authorized) -> ! {
        match a {}
    }
    fn release(&self, a: Authorized) -> ! {
        match a {}
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Diff {
    pub changed: Vec<ResourceKey>,
}

pub trait ManagedServiceV1: ProviderV1 {
    fn inventory(
        &self,
        c: &Context,
        key: ResourceKey,
    ) -> impl Future<Output = Result<ServiceGraph, Failure>> + Send;
    /// Compare observed revisions locally. Absence never proposes removal.
    fn plan(&self, graph: &ServiceGraph, target: &ServiceGraph) -> Result<Diff, Failure> {
        if graph.root != target.root
            || !graph.in_scope(&graph.root.scope)
            || !target.in_scope(&graph.root.scope)
        {
            return Err(Failure::PolicyDenied);
        }
        let mut changed: Vec<_> = target
            .resources
            .iter()
            .filter(|t| {
                !graph
                    .resources
                    .iter()
                    .any(|o| o.key == t.key && o.revision == t.revision)
            })
            .map(|o| o.key.clone())
            .collect();
        changed.sort();
        Ok(Diff { changed })
    }
    fn apply(&self, a: Authorized) -> ! {
        match a {}
    }
}
