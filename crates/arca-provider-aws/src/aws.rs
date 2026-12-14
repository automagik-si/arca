//! The only outbound transport. Test mode replaces every origin together.
use crate::{
    Failure, Result, now_ms,
    sts::Credentials,
    xml::{self, Element},
};
use arca_provider::wire::Id;
use reqwest::{Client, Response, Url};
use ring::{digest, hmac};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

const BAD: Failure = Failure::Incomplete;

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

    pub fn api(&self, service: &str, region: &Id) -> Result<Url> {
        let origin = match self.test {
            Some(addr) => format!("http://{addr}"),
            None => format!("https://{service}.{}.amazonaws.com", region.as_str()),
        };
        Url::parse(&format!("{origin}/")).map_err(|_| Failure::PolicyDenied)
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

pub async fn body(response: Response, limit: usize) -> Result<Vec<u8>> {
    if response.status() != 200 {
        return Err(BAD);
    }
    bounded(response, limit).await
}

pub async fn bounded(mut response: Response, limit: usize) -> Result<Vec<u8>> {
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
    Ok(bytes)
}

pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut data = String::new();
    for (name, value) in pairs {
        if !data.is_empty() {
            data.push('&');
        }
        data.push_str(name);
        data.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                data.push(char::from(byte));
            } else {
                data.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    data
}

// AWS requires UTC basic format. Each subtraction below is bounded by
// the remaining whole days since the Unix epoch.
fn timestamp(seconds: u64) -> Result<String> {
    let mut days = seconds / 86400;
    for year in 1970u32..=9999 {
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let length = if leap { 366 } else { 365 };
        if days >= length {
            days -= length;
            continue;
        }
        for (month, size) in [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ]
        .into_iter()
        .enumerate()
        {
            if days < size {
                return Ok(format!(
                    "{year:04}{:02}{:02}T{:02}{:02}{:02}Z",
                    month + 1,
                    days + 1,
                    seconds / 3600 % 24,
                    seconds / 60 % 60,
                    seconds % 60
                ));
            }
            days -= size;
        }
    }
    Err(BAD)
}

fn sha256(data: &str) -> String {
    hex::encode(digest::digest(&digest::SHA256, data.as_bytes()))
}

fn mac(key: &[u8], value: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), value.as_bytes())
}

pub struct Export<'a> {
    http: &'a Http,
    region: &'a Id,
    creds: &'a Credentials,
    pages: usize,
    bytes: usize,
}

#[derive(Clone, Copy)]
pub enum Query {
    Instances,
    Volumes,
    Subnets,
    Nat,
    Routes,
    Databases,
    Balancers,
}

#[derive(Default)]
struct Tokens(BTreeSet<String>);

impl Tokens {
    fn next(&mut self, token: String) -> Result<Option<String>> {
        if token.is_empty() {
            return Ok(None);
        }
        if token.len() > 4096 || token.trim() != token || !self.0.insert(token.clone()) {
            return Err(BAD);
        }
        Ok(Some(token))
    }
}

impl<'a> Export<'a> {
    pub fn new(http: &'a Http, region: &'a Id, creds: &'a Credentials) -> Self {
        Self {
            http,
            region,
            creds,
            pages: 256,
            bytes: 8 << 20,
        }
    }

    async fn post(&mut self, service: &str, target: Option<&str>, data: String) -> Result<Vec<u8>> {
        let response = self
            .signed(service, reqwest::Method::POST, "/", target, data)
            .await?;
        let page = body(response, self.bytes.min(2 << 20)).await?;
        self.bytes = self.bytes.checked_sub(page.len()).ok_or(BAD)?;
        Ok(page)
    }

    pub async fn signed(
        &mut self,
        service: &str,
        method: reqwest::Method,
        path: &str,
        target: Option<&str>,
        data: String,
    ) -> Result<Response> {
        self.pages = self.pages.checked_sub(1).ok_or(BAD)?;
        let now = now_ms()?;
        if now >= self.creds.expires_ms {
            return Err(Failure::PolicyDenied);
        }
        let time = timestamp(now / 1000)?;
        let date = time.get(..8).ok_or(BAD)?;
        let region = self.region.as_str();
        let mut url = self.http.api(service, self.region)?;
        url.set_path(path);
        let payload = sha256(&data);
        let mut headers = BTreeMap::from([
            ("content-type", "application/x-www-form-urlencoded"),
            ("host", url.authority()),
            ("x-amz-content-sha256", payload.as_str()),
            ("x-amz-date", time.as_str()),
            ("x-amz-security-token", self.creds.token.as_str()),
        ]);
        if let Some(target) = target {
            headers.insert("content-type", "application/x-amz-json-1.1");
            headers.insert("x-amz-target", target);
        }
        if service == "lambda" {
            headers.insert("content-type", "application/json");
        }
        let signed = headers.keys().copied().collect::<Vec<_>>().join(";");
        // Lambda tag paths include an ARN. Escape its separators for SigV4.
        let canonical_path = url.path().replace(':', "%3A");
        let mut canonical = format!("{method}\n{canonical_path}\n\n");
        let mut request = self.http.client.request(method, url.clone());
        for (name, value) in headers {
            canonical.push_str(&format!("{name}:{value}\n"));
            request = request.header(name, value);
        }
        canonical.push_str(&format!("\n{signed}\n{payload}"));
        let scope = format!("{date}/{region}/{service}/aws4_request");
        let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", sha256(&canonical));
        let mut key = mac(format!("AWS4{}", self.creds.secret).as_bytes(), date);
        for part in [region, service, "aws4_request"] {
            key = mac(key.as_ref(), part);
        }
        let signature = hex::encode(mac(key.as_ref(), &to_sign));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            self.creds.access
        );
        request
            .header("authorization", auth)
            .body(data)
            .send()
            .await
            .map_err(|_| BAD)
    }

    pub async fn list(&mut self, query: Query) -> Result<Vec<Element>> {
        use Query::*;
        let (action, collection, item) = match query {
            Instances => ("DescribeInstances", "reservationSet", "item"),
            Volumes => ("DescribeVolumes", "volumeSet", "item"),
            Subnets => ("DescribeSubnets", "subnetSet", "item"),
            Nat => ("DescribeNatGateways", "natGatewaySet", "item"),
            Routes => ("DescribeRouteTables", "routeTableSet", "item"),
            Databases => ("DescribeDBInstances", "DBInstances", "DBInstance"),
            Balancers => ("DescribeLoadBalancers", "LoadBalancers", "member"),
        };
        let (service, version, parameter, marker) = match query {
            Databases => ("rds", "2014-10-31", "Marker", "Marker"),
            Balancers => ("elasticloadbalancing", "2015-12-01", "Marker", "NextMarker"),
            _ => ("ec2", "2016-11-15", "NextToken", "nextToken"),
        };
        let mut tokens = Tokens::default();
        let mut next = None::<String>;
        let mut rows = Vec::new();
        for _ in 0..64 {
            let mut params: Vec<(&str, &str)> = vec![("Action", action), ("Version", version)];
            if let Some(ref token) = next {
                params.push((parameter, token));
            }
            let bytes = self.post(service, None, form(&params)).await?;
            let mut doc = xml::parse(&bytes, &format!("{action}Response"))?;
            let result = if service == "ec2" {
                &mut doc
            } else {
                let wrapper = format!("{action}Result");
                doc.only(&[&wrapper, "ResponseMetadata"])?;
                doc.child(&wrapper)?;
                doc.children
                    .iter_mut()
                    .find(|x| x.name == wrapper)
                    .ok_or(BAD)?
            };
            result.only(&[collection, marker, "requestId"])?;
            next = tokens.next(result.maybe(marker)?.unwrap_or_default().to_owned())?;
            result.child(collection)?.rows(item)?;
            let set = result
                .children
                .iter_mut()
                .find(|x| x.name == collection)
                .ok_or(BAD)?;
            rows.append(&mut set.children);
            if next.is_none() {
                return Ok(rows);
            }
        }
        Err(BAD)
    }

    pub async fn ecs(&mut self, action: Ecs, mut params: Value) -> Result<Vec<Value>> {
        let (operation, index) = match action {
            Ecs::Clusters => ("ListClusters", 0),
            Ecs::Services => ("ListServices", 1),
            Ecs::Tasks => ("ListTasks", 2),
            Ecs::DescribeServices => ("DescribeServices", 3),
            Ecs::DescribeTasks => ("DescribeTasks", 4),
        };
        let target = format!("AmazonEC2ContainerServiceV20141113.{operation}");
        let mut tokens = Tokens::default();
        let mut rows = Vec::new();
        for _ in 0..64 {
            let data = self.post("ecs", Some(&target), params.to_string()).await?;
            let page: EcsPage = serde_json::from_slice(&data).map_err(|_| BAD)?;
            let mut collections = [
                page.cluster_arns,
                page.service_arns,
                page.task_arns,
                page.services,
                page.tasks,
            ];
            if !page.failures.is_empty() || collections.iter().flatten().count() != 1 {
                return Err(BAD);
            }
            rows.extend(collections[index].take().ok_or(BAD)?);
            let Some(token) = tokens.next(page.next_token.unwrap_or_default())? else {
                return Ok(rows);
            };
            params["nextToken"] = Value::String(token);
        }
        Err(BAD)
    }
}

pub enum Ecs {
    Clusters,
    Services,
    Tasks,
    DescribeServices,
    DescribeTasks,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EcsPage {
    #[serde(default)]
    next_token: Option<String>,
    #[serde(default)]
    failures: Vec<Value>,
    cluster_arns: Option<Vec<Value>>,
    service_arns: Option<Vec<Value>>,
    task_arns: Option<Vec<Value>>,
    services: Option<Vec<Value>>,
    tasks: Option<Vec<Value>>,
}
