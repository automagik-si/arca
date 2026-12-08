//! The node's Tailscale OAuth client. Credentials go only to the fixed HTTPS origin.
use std::time::Duration;

use arca_metrics::rfc3339_ms;
use reqwest::{RequestBuilder, header::CONTENT_TYPE};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::github_api::Secret;

const TAILSCALE_API: &str = "https://api.tailscale.com/api/v2";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 1024 * 1024;
const CLOCK_SKEW_MS: u64 = 120_000;
pub(crate) const DEFAULT_TAG: &str = "tag:arca-workspace";
pub(crate) const DEFAULT_TAILNET: &str = "-";

pub(crate) fn tag_ok(tag: &str) -> bool {
    let Some(name) = tag.strip_prefix("tag:") else {
        return false;
    };
    (1..=63).contains(&name.len())
        && name.as_bytes()[0] != b'-'
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn tailnet_ok(tailnet: &str) -> bool {
    (1..=128).contains(&tailnet.len())
        && tailnet != "."
        && !tailnet.contains("..")
        && tailnet
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn client_id_ok(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn client_secret_ok(secret: &Secret) -> bool {
    (1..=512).contains(&secret.expose().chars().count())
}

pub(crate) fn read_secret<'de, D: Deserializer<'de>>(decoder: D) -> Result<Secret, D::Error> {
    String::deserialize(decoder).map(Secret::new)
}

#[derive(Clone)]
pub(crate) struct Client {
    http: reqwest::Client,
    base: String,
}

#[derive(Debug)]
pub(crate) enum Error {
    Setup,
    Request(&'static str),
    Status(&'static str, u16),
    Response(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup => f.write_str("Tailscale HTTPS could not be initialized"),
            Self::Request(doing) => write!(f, "Tailscale request failed while {doing}"),
            Self::Status(doing, code) => write!(f, "Tailscale returned HTTP {code} while {doing}"),
            Self::Response(doing) => {
                write!(f, "Tailscale returned an unusable response while {doing}")
            }
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct MintedKey {
    pub(crate) id: String,
    #[serde(deserialize_with = "read_secret")]
    pub(crate) key: Secret,
    pub(crate) expires: String,
}

impl MintedKey {
    pub(crate) fn window(&self, minted_at: u64) -> Result<MintWindow, Error> {
        let expires_at = rfc3339_ms(&self.expires)
            .filter(|&expires_at| expires_at >= minted_at)
            .ok_or(Error::Response("minting an auth key"))?;
        Ok(MintWindow {
            minted_at,
            expires_at,
        })
    }
}

/// Both timestamps are Unix milliseconds.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MintWindow {
    minted_at: u64,
    expires_at: u64,
}

impl MintWindow {
    fn contains(&self, created: u64) -> bool {
        (self.minted_at.saturating_sub(CLOCK_SKEW_MS)
            ..=self.expires_at.saturating_add(CLOCK_SKEW_MS))
            .contains(&created)
    }
}

#[derive(Deserialize)]
struct Token {
    #[serde(deserialize_with = "read_secret")]
    access_token: Secret,
}

#[derive(Deserialize)]
struct Devices {
    devices: Vec<Device>,
}

#[derive(Deserialize)]
struct Device {
    #[serde(default)]
    id: String,
    #[serde(default)]
    hostname: String,
    tags: Option<Vec<String>>,
    #[serde(default)]
    created: Value,
}

#[derive(Default)]
pub(crate) struct Cleanup {
    pub(crate) deleted: usize,
    pub(crate) complete: bool,
}

impl Client {
    pub(crate) fn new() -> Result<Self, Error> {
        Self::at(TAILSCALE_API)
    }

    // Only in-process tests can supply a different API. Production has no configuration for this.
    pub(crate) fn at(base: &str) -> Result<Self, Error> {
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Setup)?
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| Error::Setup)?;
        Ok(Self {
            http,
            base: base.into(),
        })
    }

    async fn token(&self, client_id: &str, client_secret: &Secret) -> Result<Secret, Error> {
        let doing = "exchanging the OAuth client credentials";
        let form = serde_urlencoded::to_string([
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret.expose()),
        ])
        .map_err(|_| Error::Request(doing))?;
        let token: Token = response(
            self.http
                .post(format!("{}/oauth/token", self.base))
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form),
            doing,
        )
        .await?;
        if token.access_token.expose().is_empty()
            || !token
                .access_token
                .expose()
                .bytes()
                .all(|b| b.is_ascii_graphic())
        {
            return Err(Error::Response(doing));
        }
        Ok(token.access_token)
    }

    pub(crate) async fn mint(
        &self,
        client_id: &str,
        client_secret: &Secret,
        tailnet: &str,
        tag: &str,
        instance: &str,
    ) -> Result<MintedKey, Error> {
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.mint_key(client_id, client_secret, tailnet, tag, instance),
        )
        .await
        .map_err(|_| Error::Request("minting an auth key"))?
    }

    async fn mint_key(
        &self,
        client_id: &str,
        client_secret: &Secret,
        tailnet: &str,
        tag: &str,
        instance: &str,
    ) -> Result<MintedKey, Error> {
        let doing = "minting an auth key";
        let token = self.token(client_id, client_secret).await?;
        let body = json!({
            "capabilities": { "devices": { "create": {
                "reusable": false,
                "ephemeral": false,
                "preauthorized": true,
                "tags": [tag],
            } } },
            "expirySeconds": 900,
            "description": key_description(instance),
        });
        let key: MintedKey = response(
            self.http
                .post(format!("{}/tailnet/{tailnet}/keys", self.base))
                .bearer_auth(token.expose())
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string()),
            doing,
        )
        .await?;
        if !id_ok(&key.id)
            || key.id.starts_with("tskey-")
            || key.id == token.expose()
            || key.id == client_secret.expose()
            || !(20..=40).contains(&key.expires.len())
            || !key
                .expires
                .bytes()
                .all(|b| b.is_ascii_digit() || b"-:T.Z+".contains(&b))
            || !key
                .key
                .expose()
                .strip_prefix("tskey-auth-")
                .is_some_and(id_ok)
        {
            return Err(Error::Response(doing));
        }
        Ok(key)
    }

    pub(crate) async fn cleanup(
        &self,
        client_id: &str,
        client_secret: &Secret,
        tailnet: &str,
        tag: &str,
        instance: &str,
        windows: &[MintWindow],
    ) -> Cleanup {
        let mut summary = Cleanup::default();
        // One budget for the whole cleanup, including all matching deletes.
        let attempt = async {
            let token = self.token(client_id, client_secret).await?;
            let devices: Devices = response(
                self.http
                    .get(format!("{}/tailnet/{tailnet}/devices", self.base))
                    .bearer_auth(token.expose()),
                "listing devices",
            )
            .await?;
            let mut complete = true;
            for device in devices.devices {
                if device
                    .tags
                    .as_ref()
                    .is_some_and(|tags| tags.iter().any(|t| t == tag))
                    && device.hostname.eq_ignore_ascii_case(instance)
                    && device
                        .created
                        .as_str()
                        .and_then(rfc3339_ms)
                        .is_some_and(|created| {
                            windows.iter().any(|window| window.contains(created))
                        })
                {
                    if !id_ok(&device.id) {
                        complete = false;
                        continue;
                    }
                    let deleted = send(
                        self.http
                            .delete(format!("{}/device/{}", self.base, device.id))
                            .bearer_auth(token.expose()),
                        "removing a device",
                    )
                    .await;
                    complete &= deleted.is_ok();
                    summary.deleted += usize::from(deleted.is_ok());
                }
            }
            Ok::<_, Error>(complete)
        };
        summary.complete = matches!(
            tokio::time::timeout(REQUEST_TIMEOUT, attempt).await,
            Ok(Ok(true))
        );
        summary
    }
}

fn key_description(instance: &str) -> String {
    instance
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-'))
        .take(50)
        .collect()
}

fn id_ok(id: &str) -> bool {
    (1..=256).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

async fn send(request: RequestBuilder, doing: &'static str) -> Result<reqwest::Response, Error> {
    let answer = request.send().await.map_err(|_| Error::Request(doing))?;
    let status = answer.status();
    if !status.is_success() {
        return Err(Error::Status(doing, status.as_u16()));
    }
    Ok(answer)
}

async fn response<T: serde::de::DeserializeOwned>(
    request: RequestBuilder,
    doing: &'static str,
) -> Result<T, Error> {
    let mut answer = send(request, doing).await?;
    if answer
        .content_length()
        .is_some_and(|len| len > MAX_BODY as u64)
    {
        return Err(Error::Response(doing));
    }
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(|_| Error::Request(doing))? {
        if chunk.len() > MAX_BODY - body.len() {
            return Err(Error::Response(doing));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Error::Response(doing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Body, http::StatusCode, response::Response, routing::post};

    #[test]
    fn key_description_preserves_the_longest_tenant_instance_and_filters_other_input() {
        let instance = crate::service::instance_name(Some("abcdefgh"), &"a".repeat(40));
        let description = key_description(&instance);
        assert_eq!(description.len(), 49);
        assert_eq!(description, instance);
        assert!(
            regex::Regex::new(r"^[A-Za-z0-9 -]{1,50}$")
                .unwrap()
                .is_match(&description)
        );
        assert_eq!(
            key_description(&format!("é:A-b {}", "c".repeat(60))),
            format!("A-b {}", "c".repeat(46))
        );
    }

    #[test]
    fn validates_configuration_at_path_and_tag_boundaries() {
        for tag in [
            "tag:x",
            "tag:0",
            "tag:x-y",
            &format!("tag:{}", "a".repeat(63)),
        ] {
            assert!(tag_ok(tag));
        }
        for tag in [
            "tag:",
            "tag:-x",
            "x",
            "tag:a b",
            "tag:A",
            &format!("tag:{}", "a".repeat(64)),
        ] {
            assert!(!tag_ok(tag));
        }
        for tailnet in ["-", "Example_42.net", &"a".repeat(128)] {
            assert!(tailnet_ok(tailnet));
        }
        for tailnet in [
            ".",
            "..",
            "a..b",
            "",
            "a/b",
            "a?b",
            "a#b",
            "a b",
            "a%2Fb",
            &"a".repeat(129),
        ] {
            assert!(!tailnet_ok(tailnet));
        }
        assert!(client_id_ok(&"a".repeat(128)));
        assert!(!client_id_ok(&"a".repeat(129)));
        assert!(!client_id_ok("é"));
        assert!(client_secret_ok(&Secret::new("s".repeat(512))));
        assert!(!client_secret_ok(&Secret::new("s".repeat(513))));
    }

    #[tokio::test]
    async fn credential_exchange_refuses_redirects_and_oversize_responses_without_echoing() {
        let secret = Secret::new("fixture-credential");
        let app = Router::new()
            .route(
                "/redirect/oauth/token",
                post(|| async {
                    Response::builder()
                        .status(StatusCode::TEMPORARY_REDIRECT)
                        .header("location", "/unexpected")
                        .body(Body::from("fixture-credential"))
                        .unwrap()
                }),
            )
            .route(
                "/oversize/oauth/token",
                post(|| async { "a".repeat(MAX_BODY + 1) }),
            );
        let listen = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listen.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listen, app).await.unwrap();
        });
        for (suffix, status) in [("redirect", Some(307)), ("oversize", None)] {
            let error = Client::at(&format!("{base}/{suffix}"))
                .unwrap()
                .token("fixture-client", &secret)
                .await
                .unwrap_err();
            match status {
                Some(expected) => {
                    assert!(matches!(error, Error::Status(_, code) if code == expected))
                }
                None => assert!(matches!(error, Error::Response(_))),
            }
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(secret.expose()));
                assert!(!text.contains(&base));
            }
        }
        server.abort();
    }
}
