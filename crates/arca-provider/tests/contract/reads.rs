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

fn page_key(number: usize) -> ResourceKey {
    ResourceKey {
        external_id: id(&format!("unit-{number}")),
        ..key()
    }
}

fn snapshot(count: usize) -> Mock {
    let mut mock = Mock::default();
    let mut cursor = None;
    for number in 1..=count {
        let mut page = first();
        page.resources[0].key = page_key(number);
        page.next = (number < count).then(|| id(&format!("cursor-{number}")));
        let next = page.next.clone();
        mock.pages.insert(cursor, Ok(page));
        cursor = next;
    }
    mock
}

#[tokio::test]
async fn refresh_completes_66_and_256_page_snapshots() {
    for count in [66, 256] {
        let (provider, c) = client(snapshot(count));
        let mut registry = Registry::default();
        assert_eq!(
            registry.refresh(&provider, &c).await,
            Ok(Event::InventoryComplete)
        );
        assert_eq!(registry.status(&c.scope), Inventory::Complete);
        assert!(registry.get(&c, &page_key(count)).unwrap().is_some());
    }
}

#[tokio::test]
async fn refresh_stops_before_page_257() {
    let (provider, c) = client(snapshot(257));
    let mut registry = Registry::default();
    assert_eq!(
        registry.refresh(&provider, &c).await,
        Ok(Event::InventoryPartial)
    );
    assert_eq!(registry.status(&c.scope), Inventory::Partial);
    assert!(registry.get(&c, &page_key(256)).unwrap().is_some());
    assert!(registry.get(&c, &page_key(257)).unwrap().is_none());
}

#[tokio::test]
async fn refresh_refuses_the_page_exceeding_16_mib() {
    let mut mock = snapshot(125);
    let mut prefix_bytes = 0;
    let mut last_bytes = 0;
    for response in mock.pages.values_mut() {
        let page = response.as_mut().unwrap();
        page.resources[0].dependencies = vec![key(); 1000];
        let bytes = serde_json::to_vec(page).unwrap().len();
        if page.next.is_some() {
            prefix_bytes += bytes;
        } else {
            last_bytes = bytes;
        }
    }
    assert!(prefix_bytes <= 16 << 20);
    assert!(prefix_bytes + last_bytes > 16 << 20);

    let (provider, c) = client(mock);
    let mut registry = Registry::default();
    assert_eq!(
        registry.refresh(&provider, &c).await,
        Ok(Event::InventoryPartial)
    );
    assert_eq!(registry.status(&c.scope), Inventory::Partial);
    assert!(registry.get(&c, &page_key(124)).unwrap().is_some());
    assert!(registry.get(&c, &page_key(125)).unwrap().is_none());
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
