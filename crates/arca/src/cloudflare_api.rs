//! Reconciles a dedicated Cloudflare tunnel and the DNS records owned by this node.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arca_kernel::desired::EntryId;
use arca_providers::incus::{SECRET_PREFIX, read_entry_secret};
use reqwest::Method;
use serde_json::{Value, json};

use crate::github_api::Secret;
use crate::route::{self, ACME_TOKEN, EdgeRecord, GroupTunnel, INGRESS_TOKEN};
use crate::service;

const API: &str = "https://api.cloudflare.com/client/v4";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const ANSWER_MAX: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Setup(&'static str),
    Timeout,
    Transport(&'static str),
    Status(&'static str, u16),
    Response(&'static str),
    NoZone,
    UnmanagedDnsRecord(String),
    ProtectedDnsRecord(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup(note) => f.write_str(note),
            Self::Timeout => {
                f.write_str("Cloudflare synchronization timed out. Retry the route change")
            }
            Self::Transport(operation) => write!(
                f,
                "Cloudflare request failed while {operation}. Retry the route change"
            ),
            Self::Status(operation, status) => write!(
                f,
                "Cloudflare returned HTTP {status} while {operation}. Check token permissions or retry"
            ),
            Self::Response(operation) => write!(
                f,
                "Cloudflare did not confirm success while {operation}. Check token permissions and retry"
            ),
            Self::NoZone => f.write_str(
                "Cloudflare has no accessible zone for a route hostname. Check token zone access",
            ),
            Self::ProtectedDnsRecord(hostname) => write!(
                f,
                "{hostname}: Cloudflare routing manages only CNAME records"
            ),
            Self::UnmanagedDnsRecord(hostname) => write!(
                f,
                "unmanaged_dns_record: {hostname} has a DNS record without the required ownership comment. Move or remove the conflicting record in Cloudflare, then retry"
            ),
        }
    }
}

/// Prefer the ingress credential, including an unusable file at that name. Fall back only when it is absent.
pub(crate) fn token(
    secrets_dir: &Path,
    entry: &EntryId,
    references: &BTreeMap<String, String>,
) -> Result<Secret, Error> {
    for key in [INGRESS_TOKEN, ACME_TOKEN] {
        let named = service::secret_reference(&entry.0, key);
        let reference = references.get(key).unwrap_or(&named);
        let path = reference
            .strip_prefix(SECRET_PREFIX)
            .filter(|name| {
                name.split_once('/')
                    .is_some_and(|(owner, _)| owner == entry.0)
            })
            .ok_or(Error::Setup("Cloudflare token must belong to the edge"))?;
        if !references.contains_key(key)
            && std::fs::symlink_metadata(secrets_dir.join(path))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        let value = read_entry_secret(secrets_dir, entry, reference).map_err(|_| {
            Error::Setup("Cloudflare token is unreadable. Use service_secret_set or check the private secret file")
        })?;
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error::Setup(
                "Cloudflare token is invalid. Set it with service_secret_set",
            ));
        }
        return Ok(Secret::new(value));
    }
    Err(Error::Setup(
        "Set CLOUDFLARE_INGRESS_TOKEN or CLOUDFLARE_API_TOKEN on the edge with service_secret_set",
    ))
}

pub(crate) fn sync(
    record: &EdgeRecord,
    edge: Ipv4Addr,
    token: Secret,
    adopt: &BTreeSet<String>,
    node_tag: &str,
) -> Result<(), Error> {
    #[cfg(test)]
    if let Some(api) = TEST_API.with(|api| api.borrow().clone()) {
        return sync_at(&api, record, edge, token, adopt, node_tag);
    }
    sync_at(API, record, edge, token, adopt, node_tag)
}

#[cfg(test)]
thread_local! {
    static TEST_API: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn sync_at(
    api: &str,
    record: &EdgeRecord,
    edge: Ipv4Addr,
    token: Secret,
    adopt: &BTreeSet<String>,
    node_tag: &str,
) -> Result<(), Error> {
    let client = Client::new(api, token, REQUEST_TIMEOUT)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::Setup("Cloudflare synchronization could not start"))?;
    runtime.block_on(async {
        let mut failure = None;
        let mut failed_groups = BTreeSet::new();
        for tunnel in record.valid_group_tunnels() {
            if let Err(error) = client
                .reconcile_group_tunnel(record, tunnel, node_tag)
                .await
            {
                failed_groups.insert(tunnel.group.as_str());
                failure.get_or_insert(error);
            }
        }
        if record.cloudflare.is_some()
            && let Err(error) = client.reconcile(record, edge, adopt, &failed_groups).await
        {
            failure.get_or_insert(error);
        }
        failure.map_or(Ok(()), Err)
    })
}

pub struct Client {
    http: reqwest::Client,
    api: String,
    token: Secret,
}

struct TunnelDns<'a> {
    account_id: &'a str,
    tunnel_id: &'a str,
    marker: String,
    previous_marker: Option<String>,
}

impl TunnelDns<'_> {
    fn configuration_path(&self) -> String {
        format!(
            "/accounts/{}/cfd_tunnel/{}/configurations",
            self.account_id, self.tunnel_id
        )
    }
}

pub fn group_dns_marker(group: &str) -> String {
    format!("arca-managed:group:{group}")
}

/// A connector and whether any of its Cloudflare edge connections is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelConnection {
    pub id: String,
    pub active: bool,
}

fn tunnel_path(account_id: &str, tunnel_id: &str) -> Result<String, Error> {
    if !route::cloudflare_id_ok(account_id) || !route::tunnel_id_ok(tunnel_id) {
        return Err(Error::Setup("Cloudflare account or tunnel ID is invalid"));
    }
    Ok(format!("/accounts/{account_id}/cfd_tunnel/{tunnel_id}"))
}

impl Client {
    pub fn new(api: &str, token: Secret, timeout: Duration) -> Result<Self, Error> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Setup("Cloudflare TLS could not be configured"))?
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(timeout.min(Duration::from_secs(3)))
            .timeout(timeout)
            .build()
            .map_err(|_| Error::Setup("Cloudflare HTTPS client could not be built"))?;
        Ok(Self {
            http,
            api: api.into(),
            token,
        })
    }

    pub async fn fetch_tunnel_token(
        &self,
        account_id: &str,
        tunnel_id: &str,
    ) -> Result<Secret, Error> {
        let operation = "fetching the tunnel token";
        let answer = self
            .request(
                Method::GET,
                &format!("{}/token", tunnel_path(account_id, tunnel_id)?),
                &[],
                None,
                operation,
            )
            .await?;
        answer["result"]
            .as_str()
            .filter(|token| !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()))
            .map(Secret::new)
            .ok_or(Error::Response(operation))
    }

    pub async fn tunnel_connections(
        &self,
        account_id: &str,
        tunnel_id: &str,
    ) -> Result<Vec<TunnelConnection>, Error> {
        let operation = "checking tunnel connections";
        let answer = self
            .request(
                Method::GET,
                &format!("{}/connections", tunnel_path(account_id, tunnel_id)?),
                &[],
                None,
                operation,
            )
            .await?;
        answer["result"]
            .as_array()
            .ok_or(Error::Response(operation))?
            .iter()
            .map(|connector| {
                let id = connector["id"]
                    .as_str()
                    .filter(|id| route::tunnel_id_ok(id))
                    .ok_or(Error::Response(operation))?;
                let active = connector["conns"]
                    .as_array()
                    .ok_or(Error::Response(operation))?
                    .iter()
                    .any(|connection| connection["is_pending_reconnect"] == false);
                Ok(TunnelConnection {
                    id: id.into(),
                    active,
                })
            })
            .collect()
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
        operation: &'static str,
    ) -> Result<Value, Error> {
        let transport = |error: reqwest::Error| {
            if error.is_timeout() {
                Error::Timeout
            } else {
                Error::Transport(operation)
            }
        };
        let mut url = reqwest::Url::parse(&format!("{}{path}", self.api))
            .map_err(|_| Error::Transport(operation))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(self.token.expose());
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let mut response = request.send().await.map_err(transport)?;
        if !response.status().is_success() {
            return Err(Error::Status(operation, response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if bytes.len() + chunk.len() > ANSWER_MAX {
                return Err(Error::Response(operation));
            }
            bytes.extend_from_slice(&chunk);
        }
        let answer: Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::Response(operation))?;
        if answer["success"] != true {
            return Err(Error::Response(operation));
        }
        Ok(answer)
    }

    async fn list(
        &self,
        path: &str,
        query: &[(&str, &str)],
        operation: &'static str,
    ) -> Result<Vec<Value>, Error> {
        let mut found = Vec::new();
        for page in 1..=100 {
            let page_arg = page.to_string();
            let mut query = query.to_vec();
            query.extend([("page", page_arg.as_str()), ("per_page", "50")]);
            let answer = self
                .request(Method::GET, path, &query, None, operation)
                .await?;
            let mut batch = answer["result"]
                .as_array()
                .cloned()
                .ok_or(Error::Response(operation))?;
            let more = answer["result_info"]["total_pages"]
                .as_u64()
                .map_or(batch.len() >= 50, |total| total > page);
            if more && batch.is_empty() {
                return Err(Error::Response(operation));
            }
            found.append(&mut batch);
            if !more {
                return Ok(found);
            }
        }
        Err(Error::Response(operation))
    }

    async fn reconcile(
        &self,
        record: &EdgeRecord,
        edge: Ipv4Addr,
        adopt: &BTreeSet<String>,
        failed_groups: &BTreeSet<&str>,
    ) -> Result<(), Error> {
        let config = record
            .cloudflare
            .as_ref()
            .filter(|config| config.ok())
            .ok_or(Error::Setup("Cloudflare ingress settings are invalid"))?;
        let candidates = record
            .routes
            .iter()
            .filter(|route| route.cloudflare_public() && route.ok());
        let mut public = BTreeSet::new();
        let mut fallback = BTreeSet::new();
        for route in candidates {
            let hostname = route.hostname.as_str();
            match record.group_tunnel(route) {
                Some(tunnel) if failed_groups.contains(tunnel.group.as_str()) => {
                    fallback.insert(hostname);
                }
                None if !record.invalid_group_tunnel(route) => {
                    public.insert(hostname);
                }
                _ => {}
            }
        }
        let tunnel = TunnelDns {
            account_id: &config.account_id,
            tunnel_id: &config.tunnel_id,
            marker: format!("arca-managed:{}", config.node_tag),
            previous_marker: None,
        };
        if !fallback.is_empty() {
            // Keep rules that are already on the node tunnel until group DNS can take over.
            // The node must not publish new names or change group DNS during a failed migration.
            let operation = "reading node tunnel ingress";
            let current = self
                .request(
                    Method::GET,
                    &tunnel.configuration_path(),
                    &[],
                    None,
                    operation,
                )
                .await?;
            let rules = current["result"]["config"]["ingress"]
                .as_array()
                .ok_or(Error::Response(operation))?;
            let prior: BTreeSet<_> = rules
                .iter()
                .filter_map(|rule| rule["hostname"].as_str())
                .collect();
            fallback.retain(|hostname| prior.contains(hostname));
        }
        let removals = record
            .cloudflare_removals
            .iter()
            .filter(|hostname| {
                !record.find(hostname).is_some_and(|route| {
                    route.cloudflare_public() && record.group_tunnel(route).is_some()
                })
            })
            .cloned()
            .collect();
        self.reconcile_tunnel(
            &tunnel,
            &format!("http://{edge}:{}", config.tunnel_port),
            public,
            fallback,
            &removals,
            adopt,
        )
        .await
    }

    pub async fn reconcile_group_tunnel(
        &self,
        record: &EdgeRecord,
        tunnel: &GroupTunnel,
        node_tag: &str,
    ) -> Result<(), Error> {
        if !tunnel.owner {
            return Ok(());
        }
        if !record.valid_group_tunnels().any(|valid| valid == tunnel) {
            return Err(Error::Setup("Cloudflare group tunnel settings are invalid"));
        }
        let public = record
            .routes
            .iter()
            .filter(|route| {
                route.cloudflare_public()
                    && route.ok()
                    && record.group_tunnel(route) == Some(tunnel)
            })
            .map(|route| route.hostname.as_str())
            .collect();
        let empty = BTreeSet::new();
        let dns = TunnelDns {
            account_id: &tunnel.account_id,
            tunnel_id: &tunnel.tunnel_id,
            marker: group_dns_marker(&tunnel.group),
            previous_marker: ((1..=64).contains(&node_tag.len())
                && node_tag.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                }))
            .then(|| format!("arca-managed:{node_tag}")),
        };
        self.reconcile_tunnel(
            &dns,
            &format!("http://{}:{}", tunnel.origin_host(), tunnel.tunnel_port),
            public,
            BTreeSet::new(),
            record
                .group_cloudflare_removals
                .get(&tunnel.group)
                .unwrap_or(&empty),
            &empty,
        )
        .await
    }

    async fn reconcile_tunnel(
        &self,
        config: &TunnelDns<'_>,
        origin: &str,
        public: BTreeSet<&str>,
        fallback: BTreeSet<&str>,
        removals: &BTreeSet<String>,
        adopt: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let mut ingress = public
            .union(&fallback)
            .map(|hostname| {
                json!({
                    "hostname": hostname,
                    "service": origin,
                })
            })
            .collect::<Vec<_>>();
        ingress.push(json!({"service":"http_status:404"}));
        self.request(
            Method::PUT,
            &config.configuration_path(),
            &[],
            Some(json!({"config":{"ingress":ingress}})),
            "setting tunnel ingress",
        )
        .await?;

        let mut zones = BTreeMap::new();
        let mut failure = None;
        let removals = removals
            .iter()
            .filter(|hostname| !public.contains(hostname.as_str()) && route::hostname_ok(hostname))
            .map(|hostname| (hostname.as_str(), false));
        for (hostname, present) in
            removals.chain(public.iter().copied().map(|hostname| (hostname, true)))
        {
            let result = match self.zone(config, hostname, &mut zones).await {
                Ok((zone, apex)) => {
                    self.dns(
                        config,
                        hostname,
                        &zone,
                        present,
                        apex,
                        present && adopt.contains(hostname),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(()) => {}
                Err(
                    error @ (Error::UnmanagedDnsRecord(_)
                    | Error::ProtectedDnsRecord(_)
                    | Error::NoZone),
                ) => {
                    // Each zone and name is independent once the tunnel accepts the new ingress config.
                    if failure.is_none() || matches!(error, Error::UnmanagedDnsRecord(_)) {
                        failure = Some(error);
                    }
                }
                Err(error) => return Err(failure.unwrap_or(error)),
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn zone(
        &self,
        config: &TunnelDns<'_>,
        hostname: &str,
        cache: &mut BTreeMap<String, Option<String>>,
    ) -> Result<(String, bool), Error> {
        let operation = "looking up a DNS zone";
        let mut suffix = hostname;
        while let Some((_, parent)) = suffix.split_once('.') {
            if let Some(zone) = cache.get(suffix) {
                if let Some(id) = zone {
                    return Ok((id.clone(), suffix == hostname));
                }
            } else {
                let zones = self
                    .list(
                        "/zones",
                        &[("name", suffix), ("account.id", config.account_id)],
                        operation,
                    )
                    .await?;
                let mut matching = zones.iter().filter(|zone| {
                    zone["name"]
                        .as_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case(suffix))
                });
                if let Some(zone) = matching.next() {
                    let id = cf_id(zone, operation)?;
                    if matching.next().is_some() {
                        return Err(Error::Response(operation));
                    }
                    cache.insert(suffix.into(), Some(id.into()));
                    return Ok((id.into(), suffix == hostname));
                }
                cache.insert(suffix.into(), None);
            }
            suffix = parent;
        }
        Err(Error::NoZone)
    }

    async fn dns(
        &self,
        config: &TunnelDns<'_>,
        hostname: &str,
        zone: &str,
        present: bool,
        apex: bool,
        adopt: bool,
    ) -> Result<(), Error> {
        let path = format!("/zones/{zone}/dns_records");
        let operation = "looking up DNS records";
        let marker = config.marker.as_str();
        let records = self
            .list(&path, &[("name.exact", hostname)], operation)
            .await?;
        let records = records
            .iter()
            .map(|record| {
                let name = record["name"].as_str().ok_or(Error::Response(operation))?;
                Ok(name.eq_ignore_ascii_case(hostname).then_some(record))
            })
            .filter_map(Result::transpose)
            .collect::<Result<Vec<_>, _>>()?;
        let adoptable = adopt
            && !apex
            && matches!(records.as_slice(), [record] if record["type"] == "CNAME"
                && record["comment"].as_str().is_none_or(|comment| !comment.starts_with("arca-managed:")));
        if !adoptable
            && records.iter().any(|record| {
                record["comment"] != marker
                    && !(present
                        && record["type"] == "CNAME"
                        && config
                            .previous_marker
                            .as_deref()
                            .is_some_and(|previous| record["comment"] == previous))
            })
        {
            return Err(Error::UnmanagedDnsRecord(hostname.into()));
        }
        if records.iter().any(|record| record["type"] != "CNAME") {
            return Err(Error::ProtectedDnsRecord(hostname.into()));
        }
        let records = records
            .into_iter()
            .map(|record| Ok((cf_id(record, operation)?, record)))
            .collect::<Result<Vec<_>, Error>>()?;
        if !present {
            for (id, _) in records {
                self.request(
                    Method::DELETE,
                    &format!("{path}/{id}"),
                    &[],
                    None,
                    "deleting managed DNS",
                )
                .await?;
            }
            return Ok(());
        }
        let content = format!("{}.cfargotunnel.com", config.tunnel_id.to_ascii_lowercase());
        let body = json!({
            "type": "CNAME", "name": hostname, "content": content, "proxied": true, "ttl": 1,
            "comment": marker,
        });
        match records.as_slice() {
            [] => {
                self.request(Method::POST, &path, &[], Some(body), "creating managed DNS")
                    .await?;
            }
            [(id, record)] => {
                if record["comment"] != marker
                    || !record["content"].as_str().is_some_and(|target| {
                        target.trim_end_matches('.').eq_ignore_ascii_case(&content)
                    })
                    || record["proxied"] != true
                    || record["ttl"] != 1
                {
                    self.request(
                        Method::PUT,
                        &format!("{path}/{id}"),
                        &[],
                        Some(body),
                        "updating managed DNS",
                    )
                    .await?;
                }
            }
            _ => {
                return Err(Error::Setup(
                    "Multiple managed DNS records share a route hostname. Leave one record, then retry",
                ));
            }
        }
        Ok(())
    }
}

/// Response IDs must be valid path segments before they can be used in another request.
fn cf_id<'a>(record: &'a Value, operation: &'static str) -> Result<&'a str, Error> {
    record["id"]
        .as_str()
        .filter(|id| route::cloudflare_id_ok(id))
        .ok_or(Error::Response(operation))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::route::CloudflareIngress;
    use crate::route::Reach;
    use axum::Router;
    use axum::body::to_bytes;
    use axum::extract::{Request, State};
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse;
    use std::collections::VecDeque;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::Mutex;

    const HOST: &str = "app.sub.example.com";
    const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TUNNEL: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const ZONE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const DNS: &str = "cccccccccccccccccccccccccccccccc";
    pub(crate) const TEST_SECRET: &str = "synthetic-credential";
    const EDGE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    fn record() -> EdgeRecord {
        let mut record = EdgeRecord {
            cloudflare: Some(CloudflareIngress {
                account_id: ACCOUNT.into(),
                tunnel_id: TUNNEL.into(),
                tunnel_service: "tunnel".into(),
                tunnel_port: 8080,
                node_tag: "node".into(),
            }),
            ..Default::default()
        };
        record.put(route::Route {
            hostname: HOST.into(),
            instance: "app".into(),
            project: "default".into(),
            workspace_id: None,
            workload_id: None,
            group: None,
            peer_upstreams: Vec::new(),
            certificate: None,
            address: Ipv4Addr::new(198, 51, 100, 21),
            port: 8300,
            reach: Reach::Public,
        });
        record
    }

    fn dns_record() -> Value {
        json!({
            "id": DNS, "type": "CNAME", "name": HOST,
            "content": format!("{TUNNEL}.cfargotunnel.com"), "proxied": true, "ttl": 1,
            "comment": "arca-managed:node"
        })
    }

    pub(crate) type Response = (StatusCode, Value, Duration);
    pub(crate) type Received = (Method, String, Value);
    type Exchanges = Arc<Mutex<(VecDeque<Response>, Vec<Received>)>>;

    struct Mock {
        server: tokio::task::JoinHandle<()>,
        state: Exchanges,
        origin: String,
    }

    impl Mock {
        async fn start(responses: impl IntoIterator<Item = Response>) -> Self {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let state = Arc::new(Mutex::new((responses.into_iter().collect(), Vec::new())));
            let app = Router::new()
                .fallback(|State(state): State<Exchanges>, req: Request| async move {
                    let (parts, body) = req.into_parts();
                    assert_eq!(
                        parts.headers[header::AUTHORIZATION],
                        format!("Bearer {TEST_SECRET}")
                    );
                    let body = to_bytes(body, ANSWER_MAX).await.unwrap();
                    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let (status, response, delay) = {
                        let mut state = state.lock().unwrap();
                        state.1.push((parts.method, parts.uri.to_string(), body));
                        state.0.pop_front().expect("unexpected request")
                    };
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    (
                        status,
                        [(header::LOCATION, "/redirect")],
                        axum::Json(response),
                    )
                        .into_response()
                })
                .with_state(state.clone());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self {
                server,
                state,
                origin,
            }
        }

        fn client(&self, timeout: Duration) -> Client {
            Client::new(&self.origin, Secret::new(TEST_SECRET), timeout).unwrap()
        }

        fn received(&self) -> Vec<Received> {
            let state = self.state.lock().unwrap();
            assert!(state.0.is_empty(), "some requests were never sent");
            state.1.clone()
        }
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    pub(crate) fn ok(result: Value) -> Response {
        (
            StatusCode::OK,
            json!({"success": true, "result": result}),
            Duration::ZERO,
        )
    }

    /// Run synchronous handlers against scripted Cloudflare responses on the loopback mock.
    pub(crate) async fn run_against_mock(
        responses: impl IntoIterator<Item = Response>,
        run: impl FnOnce() + Send + 'static,
    ) -> Vec<Received> {
        let mock = Mock::start(responses).await;
        let api = mock.origin.clone();
        tokio::task::spawn_blocking(move || {
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    TEST_API.replace(None);
                }
            }
            let _reset = Reset;
            TEST_API.replace(Some(api));
            run();
        })
        .await
        .unwrap();
        mock.received()
    }

    fn dns_exchange(held: Value) -> [Response; 4] {
        [
            ok(json!({})),
            ok(json!([])),
            ok(json!([
                {"id": ZONE, "name": "sub.example.com"},
                {"id": "d".repeat(32), "name": "example.com"}
            ])),
            ok(held),
        ]
    }

    fn group_record(owner: bool) -> EdgeRecord {
        let mut record = record();
        record.cloudflare = None;
        record.routes[0].group = Some("web".into());
        record.group_tunnels.push(GroupTunnel {
            group: "web".into(),
            account_id: ACCOUNT.into(),
            tunnel_id: TUNNEL.into(),
            tunnel_service: "group-tunnel".into(),
            tunnel_port: 9080,
            owner,
            origin_host: None,
        });
        record
    }

    #[tokio::test]
    async fn a_group_replica_never_calls_cloudflare() {
        let record = group_record(false);
        let mock = Mock::start([]).await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile_group_tunnel(&record, &record.group_tunnels[0], "node")
            .await
            .unwrap();
        assert!(mock.received().is_empty());
    }

    #[tokio::test]
    async fn the_owner_sets_only_group_ingress_and_its_dns_marker() {
        let mut record = group_record(true);
        let mut other = record.routes[0].clone();
        other.hostname = "other.example.com".into();
        other.group = None;
        record.put(other);
        let mock = Mock::start(dns_exchange(json!([])).into_iter().chain([ok(json!({}))])).await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile_group_tunnel(&record, &record.group_tunnels[0], "node")
            .await
            .unwrap();
        let seen = mock.received();
        assert_eq!(
            seen[0],
            (
                Method::PUT,
                format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations"),
                json!({"config":{"ingress":[{"hostname":HOST,"service":"http://arca-edge:9080"},
                {"service":"http_status:404"}]}})
            )
        );
        assert_eq!(seen[4].0, Method::POST);
        assert_eq!(seen[4].2["comment"], "arca-managed:group:web");
    }

    #[tokio::test]
    async fn a_group_can_take_over_only_its_own_nodes_cname() {
        let record = group_record(true);
        let mock = Mock::start(
            dns_exchange(json!([dns_record()]))
                .into_iter()
                .chain([ok(json!({}))]),
        )
        .await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile_group_tunnel(&record, &record.group_tunnels[0], "node")
            .await
            .unwrap();
        let seen = mock.received();
        assert_eq!(seen[4].0, Method::PUT);
        assert_eq!(seen[4].1, format!("/zones/{ZONE}/dns_records/{DNS}"));
        assert_eq!(seen[4].2["comment"], "arca-managed:group:web");

        for marker in [
            "arca-managed:another-node",
            "arca-managed:group:other",
            "unmanaged",
        ] {
            let mut held = dns_record();
            held["comment"] = json!(marker);
            let mock = Mock::start(dns_exchange(json!([held]))).await;
            let error = mock
                .client(REQUEST_TIMEOUT)
                .reconcile_group_tunnel(&record, &record.group_tunnels[0], "node")
                .await
                .unwrap_err();
            assert_eq!(error, Error::UnmanagedDnsRecord(HOST.into()));
            assert_eq!(mock.received().len(), 4);
        }
    }

    #[tokio::test]
    async fn failed_group_dns_migration_keeps_the_existing_node_ingress_until_retry() {
        const GROUP_TUNNEL: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        const NEW_HOST: &str = "new.sub.example.com";
        const NODE_HOST: &str = "node.example.com";
        let node_origin = format!("http://{EDGE}:8080");
        let mut node_dns = dns_record();
        node_dns["name"] = json!(NODE_HOST);
        let node_dns_exchange = || {
            [
                ok(json!([])),
                ok(json!([{"id":ZONE,"name":"example.com"}])),
                ok(json!([node_dns])),
            ]
        };
        let responses = [
            ok(json!({})), // Replace group ingress.
            (StatusCode::SERVICE_UNAVAILABLE, json!(null), Duration::ZERO),
            ok(json!({"config":{"ingress":[
                {"hostname":HOST,"service":node_origin},
                {"service":"http_status:404"}
            ]}})),
            ok(json!({})), // Replace node ingress without dropping the migrated name.
        ]
        .into_iter()
        .chain(node_dns_exchange())
        .chain(dns_exchange(json!([dns_record()])))
        .chain([
            ok(json!({})), // Convert the node CNAME to the group marker.
            ok(json!([])), // No exact zone or existing record for NEW_HOST.
            ok(json!([])),
            ok(json!({})), // Create the new group CNAME.
            ok(json!({})), // Drop the migrated name from node ingress after success.
        ])
        .chain(node_dns_exchange());
        let requests = run_against_mock(responses, || {
            let mut grouped = group_record(true);
            grouped.cloudflare = record().cloudflare;
            grouped.group_tunnels[0].tunnel_id = GROUP_TUNNEL.into();
            let mut new = grouped.routes[0].clone();
            new.hostname = NEW_HOST.into();
            grouped.put(new);
            let mut node_route = grouped.routes[0].clone();
            node_route.hostname = NODE_HOST.into();
            node_route.group = None;
            grouped.put(node_route);
            let reconcile = || {
                sync(
                    &grouped,
                    EDGE,
                    Secret::new(TEST_SECRET),
                    &BTreeSet::new(),
                    "node",
                )
            };
            assert_eq!(
                reconcile(),
                Err(Error::Status("looking up a DNS zone", 503))
            );
            reconcile().unwrap();
        })
        .await;
        let node_path = format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations");
        assert_eq!(requests[2].0, Method::GET);
        assert_eq!(requests[2].1, node_path);
        assert_eq!(
            requests[3],
            (
                Method::PUT,
                node_path.clone(),
                json!({"config":{"ingress":[
                    {"hostname":HOST,"service":node_origin},
                    {"hostname":NODE_HOST,"service":node_origin},
                    {"service":"http_status:404"}
                ]}})
            )
        );
        assert_eq!(requests[6].0, Method::GET);
        assert!(requests[6].1.contains(NODE_HOST));
        assert_eq!(requests[11].0, Method::PUT);
        assert_eq!(requests[11].2["comment"], "arca-managed:group:web");
        assert_eq!(
            requests[15],
            (
                Method::PUT,
                node_path,
                json!({"config":{"ingress":[
                    {"hostname":NODE_HOST,"service":node_origin},
                    {"service":"http_status:404"}
                ]}})
            )
        );
    }

    #[tokio::test]
    async fn the_tunnel_token_is_validated_and_redacted() {
        let mock = Mock::start([
            ok(json!("synthetic-tunnel-token")),
            ok(json!("synthetic token")),
            ok(json!("")),
            (
                StatusCode::FORBIDDEN,
                json!({"synthetic-tunnel-token": TEST_SECRET}),
                Duration::ZERO,
            ),
        ])
        .await;
        let client = mock.client(REQUEST_TIMEOUT);
        let token = client.fetch_tunnel_token(ACCOUNT, TUNNEL).await.unwrap();
        assert_eq!(token.expose(), "synthetic-tunnel-token");
        assert_eq!(format!("{token:?}"), "<secret>");
        for _ in 0..2 {
            assert_eq!(
                client.fetch_tunnel_token(ACCOUNT, TUNNEL).await,
                Err(Error::Response("fetching the tunnel token"))
            );
        }
        let error = client
            .fetch_tunnel_token(ACCOUNT, TUNNEL)
            .await
            .unwrap_err();
        assert_eq!(error, Error::Status("fetching the tunnel token", 403));
        assert!(!format!("{error:?} {error}").contains("synthetic"));
        assert!(mock.received().iter().all(|(method, path, _)| {
            *method == Method::GET
                && *path == format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/token")
        }));
    }

    #[tokio::test]
    async fn tunnel_connections_report_active_inactive_empty_and_http_error() {
        let inactive = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let mock = Mock::start([
            ok(json!([
                {"id": TUNNEL, "conns": [{"is_pending_reconnect": false}]},
                {"id": inactive, "conns": []}
            ])),
            ok(json!([])),
            (StatusCode::BAD_GATEWAY, json!(null), Duration::ZERO),
        ])
        .await;
        let client = mock.client(REQUEST_TIMEOUT);
        assert_eq!(
            client.tunnel_connections(ACCOUNT, TUNNEL).await.unwrap(),
            vec![
                TunnelConnection {
                    id: TUNNEL.into(),
                    active: true
                },
                TunnelConnection {
                    id: inactive.into(),
                    active: false
                }
            ]
        );
        assert!(
            client
                .tunnel_connections(ACCOUNT, TUNNEL)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            client.tunnel_connections(ACCOUNT, TUNNEL).await,
            Err(Error::Status("checking tunnel connections", 502))
        );
        assert!(mock.received().iter().all(|(method, path, _)| {
            *method == Method::GET
                && *path == format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/connections")
        }));
    }

    #[tokio::test]
    async fn public_ingress_points_at_the_edge_and_dns_converges_then_deletes() {
        let mut record = record();
        let mut private = record.routes[0].clone();
        private.hostname = "lan.example.com".into();
        private.reach = Reach::Lan;
        record.put(private);
        let mut tailnet = record.find(HOST).unwrap().clone();
        tailnet.hostname = "tail.example.com".into();
        tailnet.reach = Reach::Tailnet;
        record.put(tailnet);
        let mock = Mock::start(dns_exchange(json!([])).into_iter().chain([ok(json!({}))])).await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap();
        let seen = mock.received();
        assert_eq!(
            seen[0],
            (
                Method::PUT,
                format!("/accounts/{ACCOUNT}/cfd_tunnel/{TUNNEL}/configurations"),
                json!({
                    "config": {"ingress": [
                        {"hostname": HOST, "service": "http://192.0.2.20:8080"},
                        {"service": "http_status:404"}
                    ]}
                })
            )
        );
        assert!(seen[1].1.contains(&format!("name={HOST}")));
        assert!(seen[2].1.contains("name=sub.example.com"));
        assert!(
            seen[3]
                .1
                .starts_with(&format!("/zones/{ZONE}/dns_records?"))
        );
        assert!(seen[3].1.contains(&format!("name.exact={HOST}")));
        let mut wanted = dns_record();
        wanted.as_object_mut().unwrap().remove("id");
        assert_eq!(
            seen[4],
            (
                Method::POST,
                format!("/zones/{ZONE}/dns_records"),
                wanted.clone()
            )
        );

        let mut drift = dns_record();
        drift["content"] = json!("old.example.com");
        let mock = Mock::start(
            dns_exchange(json!([drift]))
                .into_iter()
                .chain([ok(json!({}))]),
        )
        .await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap();
        assert_eq!(
            mock.received()[4],
            (
                Method::PUT,
                format!("/zones/{ZONE}/dns_records/{DNS}"),
                wanted
            )
        );

        let mock = Mock::start(dns_exchange(json!([dns_record()]))).await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap();
        assert_eq!(mock.received().len(), 4);

        record.remove(HOST);
        record.cloudflare_removals.insert(HOST.into());
        let mock = Mock::start(
            dns_exchange(json!([dns_record()]))
                .into_iter()
                .chain([ok(json!({}))]),
        )
        .await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap();
        let seen = mock.received();
        assert_eq!(
            seen[0].2,
            json!({"config":{"ingress":[{"service":"http_status:404"}]}})
        );
        assert_eq!(
            seen[4],
            (
                Method::DELETE,
                format!("/zones/{ZONE}/dns_records/{DNS}"),
                Value::Null
            )
        );

        let mock = Mock::start(dns_exchange(json!([]))).await;
        mock.client(REQUEST_TIMEOUT)
            .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap();
        assert_eq!(mock.received().len(), 4);
    }

    #[tokio::test]
    async fn tunnel_ingress_is_sorted_and_ignores_backend_address_changes() {
        let mut record = record();
        let mut first = record.routes[0].clone();
        first.hostname = "a.example.com".into();
        record.routes.push(first);
        let mut bodies = Vec::new();
        for backend in [
            Ipv4Addr::new(198, 51, 100, 30),
            Ipv4Addr::new(198, 51, 100, 31),
        ] {
            record.routes[0].address = backend;
            let mock =
                Mock::start([(StatusCode::SERVICE_UNAVAILABLE, json!({}), Duration::ZERO)]).await;
            let _ = mock
                .client(REQUEST_TIMEOUT)
                .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
                .await
                .unwrap_err();
            bodies.push(mock.received()[0].2.clone());
        }
        assert_eq!(bodies[0], bodies[1]);
        assert_eq!(
            bodies[0]["config"]["ingress"],
            json!([
                {"hostname":"a.example.com","service":"http://192.0.2.20:8080"},
                {"hostname":HOST,"service":"http://192.0.2.20:8080"},
                {"service":"http_status:404"}
            ])
        );
    }

    #[tokio::test]
    async fn unmanaged_records_block_every_dns_mutation_for_the_name() {
        let mut record = record();
        for (remove, comment) in [
            (false, Value::Null),
            (true, json!("arca-managed:another-node")),
        ] {
            let mut unmanaged = dns_record();
            unmanaged["id"] = json!("d".repeat(32));
            unmanaged["type"] = json!("TXT");
            unmanaged["comment"] = comment;
            let mock = Mock::start(dns_exchange(json!([dns_record(), unmanaged]))).await;
            if remove {
                record.remove(HOST);
                record.cloudflare_removals.insert(HOST.into());
            }
            let error = mock
                .client(REQUEST_TIMEOUT)
                .reconcile(&record, EDGE, &BTreeSet::new(), &BTreeSet::new())
                .await
                .unwrap_err();
            assert_eq!(error, Error::UnmanagedDnsRecord(HOST.into()));
            assert!(error.to_string().contains("unmanaged_dns_record"));
            assert!(
                mock.received()[1..]
                    .iter()
                    .all(|(method, _, _)| method == Method::GET)
            );
        }
    }

    #[tokio::test]
    async fn adoption_never_changes_other_record_types_the_zone_apex_or_another_nodes_cname() {
        let adopt = BTreeSet::from([HOST.into()]);
        for kind in ["A", "AAAA", "MX", "TXT", "NS", "SRV", "CAA"] {
            let mut unmanaged = dns_record();
            unmanaged["type"] = json!(kind);
            unmanaged["comment"] = Value::Null;
            let mock = Mock::start(dns_exchange(json!([unmanaged]))).await;
            assert_eq!(
                mock.client(REQUEST_TIMEOUT)
                    .reconcile(&record(), EDGE, &adopt, &BTreeSet::new())
                    .await,
                Err(Error::UnmanagedDnsRecord(HOST.into()))
            );
            assert!(
                mock.received()[1..]
                    .iter()
                    .all(|(method, _, _)| *method == Method::GET)
            );
        }

        let mut unmanaged = dns_record();
        unmanaged["comment"] = json!("arca-managed:another-node");
        let mock = Mock::start(dns_exchange(json!([unmanaged.clone()]))).await;
        assert_eq!(
            mock.client(REQUEST_TIMEOUT)
                .reconcile(&record(), EDGE, &adopt, &BTreeSet::new())
                .await,
            Err(Error::UnmanagedDnsRecord(HOST.into()))
        );
        assert_eq!(mock.received().len(), 4);

        unmanaged["comment"] = Value::Null;
        let mock = Mock::start([
            ok(json!({})),
            ok(json!([{"id":ZONE,"name":HOST}])),
            ok(json!([unmanaged])),
        ])
        .await;
        assert_eq!(
            mock.client(REQUEST_TIMEOUT)
                .reconcile(&record(), EDGE, &adopt, &BTreeSet::new())
                .await,
            Err(Error::UnmanagedDnsRecord(HOST.into()))
        );
        assert_eq!(mock.received().len(), 3);
    }

    #[tokio::test]
    async fn the_ownership_check_reads_all_dns_pages_before_mutating_records() {
        let mut responses = dns_exchange(json!([dns_record()]));
        responses[3].1["result_info"] = json!({"total_pages": 2});
        let mut unmanaged = dns_record();
        unmanaged["id"] = json!("d".repeat(32));
        unmanaged.as_object_mut().unwrap().remove("comment");
        let mock = Mock::start(responses.into_iter().chain([ok(json!([unmanaged]))])).await;
        let error = mock
            .client(REQUEST_TIMEOUT)
            .reconcile(&record(), EDGE, &BTreeSet::new(), &BTreeSet::new())
            .await
            .unwrap_err();
        assert_eq!(error, Error::UnmanagedDnsRecord(HOST.into()));
        let seen = mock.received();
        assert!(seen[4].1.contains("page=2"));
        assert!(seen[1..].iter().all(|(method, _, _)| method == Method::GET));
    }

    #[tokio::test]
    async fn transient_failures_redirects_and_error_bodies_are_scrubbed() {
        for (status, delay, timeout, expected) in [
            (
                StatusCode::BAD_GATEWAY,
                Duration::ZERO,
                REQUEST_TIMEOUT,
                Error::Status("setting tunnel ingress", 502),
            ),
            (
                StatusCode::TEMPORARY_REDIRECT,
                Duration::ZERO,
                REQUEST_TIMEOUT,
                Error::Status("setting tunnel ingress", 307),
            ),
            (
                StatusCode::OK,
                Duration::from_secs(2),
                Duration::from_millis(200),
                Error::Timeout,
            ),
        ] {
            let mock = Mock::start([(
                status,
                json!({"success":false, "errors":[TEST_SECRET]}),
                delay,
            )])
            .await;
            let error = mock
                .client(timeout)
                .reconcile(&record(), EDGE, &BTreeSet::new(), &BTreeSet::new())
                .await
                .unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(mock.received().len(), 1);
            for rendered in [error.to_string(), format!("{error:?}")] {
                assert!(!rendered.contains(TEST_SECRET));
                assert!(!rendered.contains(&mock.origin));
                assert!(!rendered.contains(ACCOUNT));
            }
        }
    }

    #[test]
    fn ingress_token_precedes_the_acme_token_and_unsafe_files_fail_closed() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "arca-cf-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        )));
        let root = scratch.0.join("secrets");
        let entry = EntryId(service::entry_id(None, "edge"));
        let acme = service::secret_file(&root, &entry.0, ACME_TOKEN).unwrap();
        let ingress = service::secret_file(&root, &entry.0, INGRESS_TOKEN).unwrap();
        let mut refs = BTreeMap::new();
        service::write_secret(&acme, "fallback-fixture").unwrap();
        assert_eq!(
            token(&root, &entry, &refs).unwrap().expose(),
            "fallback-fixture"
        );
        service::write_secret(&ingress, TEST_SECRET).unwrap();
        assert_eq!(token(&root, &entry, &refs).unwrap().expose(), TEST_SECRET);
        fs::set_permissions(&ingress, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(token(&root, &entry, &refs).is_err());
        fs::remove_file(&ingress).unwrap();
        symlink(&acme, &ingress).unwrap();
        assert!(token(&root, &entry, &refs).is_err());
        fs::remove_file(&ingress).unwrap();
        symlink(ingress.with_extension("missing"), &ingress).unwrap();
        assert!(token(&root, &entry, &refs).is_err());
        let rotated = ingress.with_file_name("rotated");
        service::write_secret(&rotated, TEST_SECRET).unwrap();
        refs.insert(
            INGRESS_TOKEN.into(),
            format!("{SECRET_PREFIX}{}/rotated", entry.0),
        );
        assert_eq!(token(&root, &entry, &refs).unwrap().expose(), TEST_SECRET);
    }
}
