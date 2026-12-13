use super::*;
fn observation() -> Observation {
    Observation {
        key: key(),
        revision: proof(),
        observed_ms: NOW,
        ownership: Field::Unknown(Reason::Missing),
        cost_micros: Field::Unknown(Reason::Denied),
        dependencies: vec![],
    }
}
fn first() -> Page {
    Page {
        snapshot: id("one"),
        next: Some(id("more")),
        partial: false,
        resources: vec![observation()],
    }
}
fn client(mock: Mock) -> (MockClient<Broker, Fake>, Context) {
    let v = verified(&policy());
    let c = context(&v);
    (
        MockClient::new(mock, c.scope.clone(), v, Broker, Fake).unwrap(),
        c,
    )
}

#[tokio::test]
async fn observed_only_and_partial_on_denied_repeated_or_changed_page() {
    for mode in 0..5 {
        let mut last = Page {
            snapshot: id("one"),
            next: None,
            partial: false,
            resources: vec![],
        };
        let response = match mode {
            1 => Err(Failure::NeedsConsent),
            2 => {
                last.snapshot = id("two");
                Ok(last)
            }
            3 => {
                last.next = Some(id("more"));
                Ok(last)
            }
            4 => {
                last.partial = true;
                Ok(last)
            }
            _ => Ok(last),
        };
        let (provider, c) = client(Mock {
            pages: [(None, Ok(first())), (Some(id("more")), response)].into(),
            ..Mock::default()
        });
        let mut registry = Registry::default();
        let event = registry.refresh(&provider, &c).await.unwrap();
        if mode == 0 {
            assert_eq!(event, Event::InventoryComplete);
            assert_eq!(registry.status(&c.scope), Inventory::Complete);
        } else {
            assert_eq!(event, Event::InventoryPartial);
            assert_eq!(registry.status(&c.scope), Inventory::Partial);
        }
        let record = registry.get(&c, &key()).unwrap().unwrap();
        assert_eq!(record.phase, Phase::Observed);
        assert_eq!(
            record.observation.cost_micros,
            Field::Unknown(Reason::Denied)
        );
        let mut foreign = key();
        foreign.scope.tenant = id("beta");
        assert!(matches!(
            registry.get(&c, &foreign),
            Err(Failure::PolicyDenied)
        ));
    }
}

#[tokio::test]
async fn reject_tenant_collisions_in_context_resources_and_edges() {
    for edge in [true, false] {
        let mut page = first();
        let mut other = key();
        other.scope.tenant = id("beta");
        if edge {
            page.resources[0].dependencies.push(other.clone());
        } else {
            page.resources[0].key = other.clone();
        }
        let (provider, mut c) = client(Mock {
            pages: [(None, Ok(page))].into(),
            ..Mock::default()
        });
        assert_eq!(
            provider.observe(&c, other.clone()).await,
            Err(Failure::PolicyDenied)
        );
        let mut registry = Registry::default();
        assert_eq!(
            registry.refresh(&provider, &c).await,
            Err(Failure::PolicyDenied)
        );
        assert!(registry.get(&c, &key()).unwrap().is_none());
        c.scope = other.scope;
        assert_eq!(
            provider.discover(&c, PageQuery::default()).await,
            Err(Failure::PolicyDenied)
        );
    }
}

#[tokio::test]
async fn local_views_and_pure_diff() {
    let p = policy();
    let q = quote(&p, 0, "native", 10);
    let g = ServiceGraph {
        root: key(),
        resources: vec![observation()],
    };
    let (provider, mut c) = client(Mock {
        observations: [(key(), observation())].into(),
        graph: Some(g.clone()),
        quotes: vec![q.clone()],
        progress: Some(Progress {
            operation: proof(),
            complete: true,
        }),
        ..Mock::default()
    });
    let Spec::Endpoint(spec) = p.spec else {
        panic!()
    };
    assert_eq!(provider.quote(&c, &spec).await.unwrap(), vec![q]);
    assert_eq!(provider.observe(&c, key()).await.unwrap(), observation());
    assert!(provider.poll(&c, proof()).await.unwrap().complete);
    assert_eq!(provider.inventory(&c, key()).await.unwrap(), g);
    let mut desired = g.clone();
    desired.resources[0].revision = Digest::of(b"changed");
    assert_eq!(provider.plan(&g, &desired).unwrap().changed, vec![key()]);
    c.deadline_ms = NOW;
    assert_eq!(
        provider.observe(&c, key()).await,
        Err(Failure::NeedsConsent)
    );
}

#[tokio::test]
async fn capacity_observation_and_host_quote_are_separately_scoped() {
    let mut p = policy();
    p.sources[0].methods = [Method::CapacityObserve, Method::Quote].into();
    p.spec = Spec::Host(HostSpec {
        image: proof(),
        architecture: id("arm64"),
        cores: 2,
        memory_mib: 2048,
        disk_gib: 10,
        network: proof(),
        persistent_state: true,
        placement: p.spec.placement().clone(),
    });
    let v = verified(&p);
    let c = context(&v);
    let provider = MockClient::new(
        Mock {
            observations: [(key(), observation())].into(),
            ..Mock::default()
        },
        c.scope.clone(),
        v,
        Broker,
        Fake,
    )
    .unwrap();
    let Spec::Host(spec) = p.spec else { panic!() };
    assert!(provider.quote(&c, &spec).await.unwrap().is_empty());
    assert_eq!(provider.observe(&c, key()).await.unwrap(), observation());
    assert_eq!(
        provider.inventory(&c, key()).await,
        Err(Failure::Unsupported)
    );
}
