//! The only outbound transport. Test mode replaces every origin together.
use crate::{Failure, Result};
use reqwest::{Client, Response, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeSet;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

pub struct Http {
    pub client: Client,
    test: Option<SocketAddr>,
}

impl Http {
    pub fn new(test: Option<SocketAddr>) -> Result<Self> {
        if let Some(addr) = test
            && (addr.port() == 0
                || !matches!(
                    addr.ip(),
                    IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
                ))
        {
            return Err(Failure::PolicyDenied);
        }
        let tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Incomplete)?
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| Failure::Incomplete)?;
        Ok(Self { client, test })
    }

    pub fn api(&self, service: &str, path: &str) -> Result<Url> {
        let origin = match self.test {
            Some(addr) => format!("http://{addr}"),
            None => format!("https://{service}.googleapis.com"),
        };
        Url::parse(&format!("{origin}/{path}")).map_err(|_| Failure::PolicyDenied)
    }

    pub fn oidc(&self, raw: &str) -> Result<Url> {
        let url = Url::parse(raw).map_err(|_| Failure::PolicyDenied)?;
        let valid = match self.test {
            Some(addr) => url.origin().ascii_serialization() == format!("http://{addr}"),
            None => url.scheme() == "https",
        };
        if !valid
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Failure::PolicyDenied);
        }
        Ok(url)
    }
}

pub async fn body<T: DeserializeOwned>(response: Response, limit: usize) -> Result<(T, usize)> {
    if response.status() != 200 {
        return Err(Failure::Incomplete);
    }
    bounded_json(response, limit).await
}

pub async fn bounded_json<T: DeserializeOwned>(
    mut response: Response,
    limit: usize,
) -> Result<(T, usize)> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(Failure::Incomplete);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Incomplete)? {
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|n| n > limit)
        {
            return Err(Failure::Incomplete);
        }
        bytes.extend_from_slice(&chunk);
    }
    let data = serde_json::from_slice(&bytes).map_err(|_| Failure::Incomplete)?;
    Ok((data, bytes.len()))
}

// Decode pagination separately so duplicate tokens, nulls and non-strings
// cannot be silently overwritten by a map and turn a prefix into a full scan.
#[derive(Deserialize)]
struct ListPage {
    #[serde(default, rename = "nextPageToken")]
    next: String,
    #[serde(flatten)]
    fields: serde_json::Map<String, Value>,
}

pub enum Collection<'a> {
    Required(&'a str),
    Services,
    Buckets,
    Firewalls,
    Sql(&'static str),
}

impl Collection<'_> {
    // Protobuf may omit empty repeated fields. Only accept the metadata
    // expected for this particular list after pagination has ended.
    fn allows_empty(&self, page: &Value) -> bool {
        let Some(fields) = page.as_object() else {
            return false;
        };
        let only_kind = |kind: &str| fields.len() == 1 && page["kind"] == kind;
        match self {
            Self::Required(_) => false,
            Self::Services => fields.is_empty(),
            Self::Buckets => only_kind("storage#buckets"),
            Self::Sql(kind) => fields.is_empty() || only_kind(kind),
            Self::Firewalls => {
                page["kind"] == "compute#firewallList"
                    && fields.iter().all(|(key, value)| {
                        matches!(key.as_str(), "kind" | "id" | "selfLink") && value.is_string()
                    })
            }
        }
    }
}

pub struct Export<'a> {
    http: &'a Http,
    token: &'a str,
    full_scan: bool,
    pages: usize,
    bytes: usize,
}

impl<'a> Export<'a> {
    pub fn new(http: &'a Http, token: &'a str, full_scan: bool) -> Self {
        Self {
            http,
            token,
            full_scan,
            pages: 256,
            bytes: 8 << 20,
        }
    }

    pub async fn list(
        &mut self,
        service: &str,
        path: &str,
        collection: Collection<'_>,
    ) -> Result<Vec<Value>> {
        let field = match collection {
            Collection::Required(name) => name,
            Collection::Services => "services",
            _ => "items",
        };
        let base = self.http.api(service, path)?;
        let mut url = base.clone();
        let mut seen = BTreeSet::new();
        let mut rows = Vec::new();
        for index in 0..64 {
            self.pages = self.pages.checked_sub(1).ok_or(Failure::Incomplete)?;
            let response = self
                .http
                .client
                .get(url)
                .bearer_auth(self.token)
                .send()
                .await
                .map_err(|_| Failure::Incomplete)?;
            let limit = self.bytes.min(2 << 20);
            // A denial after pagination starts, or on a child of a known
            // instance, cannot establish that the whole facet is empty.
            if response.status() == 403
                && self.full_scan
                && index == 0
                && matches!(
                    (service, &collection),
                    ("run", Collection::Services)
                        | ("sqladmin", Collection::Sql("sql#instancesList"))
                )
            {
                let (body, size) = bounded_json::<Value>(response, limit).await?;
                self.bytes = self.bytes.checked_sub(size).ok_or(Failure::Incomplete)?;
                return if service_disabled(&body["error"]) {
                    Ok(Vec::new())
                } else {
                    Err(Failure::Incomplete)
                };
            }
            let (list, size) = body::<ListPage>(response, limit).await?;
            let mut page = Value::Object(list.fields);
            self.bytes = self.bytes.checked_sub(size).ok_or(Failure::Incomplete)?;
            check_page(&page)?;
            if path.contains("/aggregated/") {
                for group in page["items"]
                    .as_object_mut()
                    .ok_or(Failure::Incomplete)?
                    .values_mut()
                {
                    check_page(group)?;
                    if group.get(field).is_none()
                        && group["warning"]["code"] == "NO_RESULTS_ON_PAGE"
                    {
                        continue;
                    }
                    rows.append(group[field].as_array_mut().ok_or(Failure::Incomplete)?);
                }
            } else if let Some(value) = page.get_mut(field) {
                rows.append(value.as_array_mut().ok_or(Failure::Incomplete)?);
            } else if !list.next.is_empty() || !collection.allows_empty(&page) {
                return Err(Failure::Incomplete);
            }
            if list.next.is_empty() {
                return Ok(rows);
            }
            if list.next.len() > 4096 || !seen.insert(list.next.clone()) {
                return Err(Failure::Incomplete);
            }
            url = base.clone();
            url.query_pairs_mut().append_pair("pageToken", &list.next);
        }
        Err(Failure::Incomplete)
    }
}

fn service_disabled(error: &Value) -> bool {
    error["status"] == "PERMISSION_DENIED"
        && error["details"]
            .as_array()
            .is_some_and(|details| details.iter().any(|d| d["reason"] == "SERVICE_DISABLED"))
}

fn check_page(page: &Value) -> Result<()> {
    if !page.is_object()
        || page.get("error").is_some()
        || [
            "unreachables",
            "unreachable",
            "warnings",
            "errors",
            "unreachableLocations",
        ]
        .iter()
        .any(|key| {
            page.get(key)
                .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
        })
        || ["partial", "truncated", "incomplete"]
            .iter()
            .any(|key| page.get(key).is_some_and(|v| v != false))
        || page
            .get("warning")
            .is_some_and(|w| w["code"] != "NO_RESULTS_ON_PAGE")
    {
        return Err(Failure::Incomplete);
    }
    Ok(())
}
