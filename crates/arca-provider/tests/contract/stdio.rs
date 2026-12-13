use super::*;
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new(mode: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "provider-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(path.join("mode"), mode).unwrap();
        fs::write(path.join("fixture"), IMAGE).unwrap();
        fs::set_permissions(path.join("fixture"), fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn manifest(&self, capabilities: &[&str]) {
        let manifest = json!({"name":"fixture","executable":"fixture","protocol":"arca-provider/v1",
            "sha256":Digest::of(IMAGE),"capabilities":capabilities});
        fs::write(self.0.join("fixture.json"), manifest.to_string()).unwrap();
        fs::set_permissions(
            self.0.join("fixture.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    fn calls(&self) -> String {
        fs::read_to_string(self.0.join("calls")).unwrap()
    }
    async fn start(&self, p: &HostPolicy) -> Result<StdioClient<Broker, Fake>, Failure> {
        StdioClient::start(&self.0, &self.0, key().scope, verified(p), Broker, Fake).await
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
const IMAGE: &[u8] = include_bytes!("../fixtures/provider.py");
const METHODS: &[&str] = &["inventory.discover", "quote.get", "inventory.observe"];

fn pinned() -> HostPolicy {
    let mut p = policy();
    p.sources[0].image = Digest::of(IMAGE);
    p
}

#[tokio::test]
async fn closed_manifest_refuses_mutations_before_launch() {
    let f = Fixture::new("ok");
    for method in [
        "capacity.ensure",
        "capacity.scale",
        "capacity.release",
        "extract.begin",
        "extract.read",
        "extract.verify",
        "extract.rollback",
        "cutover.prepare",
        "cutover.switch",
        "cutover.observe",
        "cutover.retire",
        "unknown",
        "inventory.discover",
    ] {
        f.manifest(&["inventory.discover", method]);
        assert!(matches!(
            f.start(&pinned()).await,
            Err(Failure::Unsupported)
        ));
    }
    f.manifest(METHODS);
    assert!(matches!(
        f.start(&policy()).await,
        Err(Failure::PolicyDenied)
    ));
    fs::set_permissions(f.0.join("fixture.json"), fs::Permissions::from_mode(0o660)).unwrap();
    assert!(matches!(
        f.start(&pinned()).await,
        Err(Failure::Unsupported)
    ));
    assert!(!f.0.join("calls").exists());
}

#[tokio::test]
async fn reject_unknown_major_protocol_duplicate_and_extra_methods() {
    for mode in ["major", "protocol", "duplicate", "extra", "write"] {
        let f = Fixture::new(mode);
        f.manifest(METHODS);
        assert!(f.start(&pinned()).await.is_err());
        assert_eq!(f.calls(), "initialize\n");
    }
}

#[tokio::test]
async fn only_negotiated_authorized_reads_cross_stdio() {
    let f = Fixture::new("ok");
    f.manifest(METHODS);
    let p = pinned();
    let provider = f.start(&p).await.unwrap();
    let mut c = context(&verified(&p));
    assert_eq!(
        provider.capabilities(),
        [Method::Discover, Method::Quote].into()
    );
    assert_eq!(provider.observe(&c, key()).await, Err(Failure::Unsupported));
    assert_eq!(provider.poll(&c, proof()).await, Err(Failure::Unsupported));
    c.grant_ref = id("revoked");
    assert_eq!(
        provider.discover(&c, PageQuery::default()).await,
        Err(Failure::NeedsConsent)
    );
    c.grant_ref = id("local-sentinel");
    assert_eq!(f.calls(), "initialize\n");
    let mut registry = Registry::default();
    let event = registry.refresh(&provider, &c).await.unwrap();
    assert_eq!(event, Event::InventoryComplete);
    let Spec::Endpoint(spec) = p.spec else {
        panic!()
    };
    let offers = provider.quote(&c, &spec).await.unwrap();
    let decision = verified(&pinned()).rank(&offers, NOW).unwrap();
    assert_eq!(decision.ranked[0].effective_micros, 21);
    assert_eq!(offers[0].energy_wh, Field::Unknown(Reason::Unmeasured));
    assert_eq!(f.calls(), "initialize\ninventory.discover\nquote.get\n");
    assert!(!format!("{event:?}").contains("sentinel"));
}

#[tokio::test]
async fn typed_errors_discard_diagnostics_and_protocol_faults_close() {
    for mode in [
        "error",
        "field",
        "wrong-id",
        "duplicate-key",
        "missing-next",
        "promotion",
    ] {
        let f = Fixture::new(mode);
        f.manifest(METHODS);
        let p = pinned();
        let provider = f.start(&p).await.unwrap();
        let c = context(&verified(&p));
        for _ in 0..2 {
            let error = provider
                .discover(&c, PageQuery::default())
                .await
                .unwrap_err();
            assert_eq!(
                error,
                if mode == "error" {
                    Failure::RetryAfter(23)
                } else {
                    Failure::Incomplete
                }
            );
            assert!(!format!("{error:?}").contains("sentinel"));
        }
        assert_eq!(
            f.calls().lines().count(),
            if mode == "error" { 3 } else { 2 }
        );
    }
}

#[tokio::test]
async fn signed_mask_narrows_negotiation_and_expired_policy_never_launches() {
    let f = Fixture::new("ok");
    f.manifest(METHODS);
    let mut p = pinned();
    p.expires_ms = NOW;
    assert!(matches!(f.start(&p).await, Err(Failure::NeedsConsent)));
    assert!(!f.0.join("calls").exists());
    let mut p = pinned();
    p.sources[0].methods.remove(&Method::Quote);
    let provider = f.start(&p).await.unwrap();
    let c = context(&verified(&p));
    assert_eq!(provider.capabilities(), [Method::Discover].into());
    assert_eq!(provider.quote(&c, &p.spec).await, Err(Failure::Unsupported));
    assert_eq!(f.calls(), "initialize\n");
}

#[tokio::test]
async fn concurrent_reads_share_one_session_and_preserve_request_identity() {
    let f = Fixture::new("ok");
    f.manifest(METHODS);
    let p = pinned();
    let provider = f.start(&p).await.unwrap();
    let c = context(&verified(&p));
    let (page, offers) = tokio::join!(
        provider.discover(&c, PageQuery::default()),
        provider.quote(&c, &p.spec)
    );
    assert_eq!(page.unwrap().snapshot, id("one"));
    assert_eq!(offers.unwrap()[0].id, id("burst"));
    assert_eq!(f.calls().lines().count(), 3);
}
