//! The role comes from the caller, never from the assertion. The work directory
//! supplies trust anchors separately from the untrusted JWT.
use crate::{
    Failure, Result,
    gcp::{Http, body},
    now_ms,
};
use arca_provider::wire::Id;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::header::{ETAG, HeaderValue, IF_NONE_MATCH};
use ring::signature;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use std::collections::BTreeSet;

const DENIED: Failure = Failure::PolicyDenied;
const CLOUD: &str = "https://www.googleapis.com/auth/cloud-platform";
const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRole {
    Lifecycle,
    Runtime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    project: Id,
    account: Id,
    subject: String,
    audience: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Federation {
    issuer: String,
    jwks_uri: String,
    lifecycle: Identity,
    runtime: Identity,
    role: IdentityRole,
    #[serde(skip)]
    cache: Option<(HeaderValue, Vec<Key>)>,
}

#[derive(Deserialize)]
struct Header {
    kid: String,
    alg: String,
    #[serde(default)]
    crit: Vec<String>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    project_id: String,
    exp: u64,
    nbf: Option<u64>,
    role: Option<IdentityRole>,
}

#[derive(Deserialize)]
struct Set {
    keys: Vec<Key>,
}

#[derive(Deserialize, Clone)]
struct Key {
    kid: String,
    kty: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    purpose: Option<String>,
    key_ops: Option<Vec<String>>,
    exp: Option<u64>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

fn decode(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| DENIED)
}

fn segment<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_slice(&decode(text)?).map_err(|_| DENIED)
}

impl Key {
    fn verify(&self, alg: &str, message: &[u8], sig: &[u8], now: u64) -> Result<()> {
        if self.alg.as_deref().is_some_and(|a| a != alg)
            || self.purpose.as_deref().is_some_and(|p| p != "sig")
            || self
                .key_ops
                .as_ref()
                .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
            || self.exp.is_some_and(|t| t <= now)
        {
            return Err(DENIED);
        }
        let bytes = |v: &Option<String>| decode(v.as_deref().ok_or(DENIED)?);
        match (alg, self.kty.as_str(), self.crv.as_deref()) {
            ("ES256", "EC", Some("P-256")) => {
                let (x, y) = (bytes(&self.x)?, bytes(&self.y)?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(DENIED);
                }
                let point = [&[4u8][..], &x, &y].concat();
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, sig)
            }
            ("RS256", "RSA", None) => signature::RsaPublicKeyComponents {
                n: bytes(&self.n)?,
                e: bytes(&self.e)?,
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig),
            _ => return Err(DENIED),
        }
        .map_err(|_| DENIED)
    }
}

#[derive(Deserialize)]
struct Sts {
    access_token: String,
    token_type: String,
    expires_in: u64,
    issued_token_type: String,
}

#[derive(Deserialize)]
struct Access {
    #[serde(rename = "accessToken")]
    token: String,
}

async fn post<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    data: serde_json::Value,
) -> Result<T> {
    let response = request
        .header("Content-Type", "application/json")
        .body(data.to_string())
        .send()
        .await
        .map_err(|_| Failure::Incomplete)?;
    Ok(body(response, 64 << 10).await?.0)
}

fn label(id: &Id) -> bool {
    id.as_str()
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub enum AccessMode {
    Inventory,
    Lifecycle,
}

impl Federation {
    pub fn runtime_account(&self) -> String {
        format!(
            "{}@{}.iam.gserviceaccount.com",
            self.runtime.account.as_str(),
            self.runtime.project.as_str()
        )
    }

    fn identity(&self, role: IdentityRole, project: &Id) -> Result<&Identity> {
        let (l, r) = (&self.lifecycle, &self.runtime);
        let identity = match role {
            IdentityRole::Lifecycle => l,
            IdentityRole::Runtime => r,
        };
        if self.role != role
            || &identity.project != project
            || l.project == r.project
            || l.audience == r.audience
            || l.subject == r.subject
            || [l, r].iter().any(|i| {
                !label(&i.project)
                    || !label(&i.account)
                    || i.subject.trim().is_empty()
                    || i.audience.trim().is_empty()
            })
        {
            return Err(DENIED);
        }
        Ok(identity)
    }

    // Revalidate even a known kid so revocation takes effect on the next read.
    // A miss always gets a full key set. Never fall back to stale keys on error.
    async fn key(&mut self, http: &Http, kid: &str) -> Result<Key> {
        let mut request = http.client.get(http.oidc(&self.jwks_uri)?);
        let cached = self
            .cache
            .take()
            .filter(|(_, keys)| keys.iter().any(|k| k.kid == kid));
        if let Some((etag, _)) = &cached {
            request = request.header(IF_NONE_MATCH, etag.clone());
        }
        let response = request.send().await.map_err(|_| Failure::Incomplete)?;
        let (etag, mut keys) = if response.status() == 304 {
            let (tag, keys) = cached.ok_or(DENIED)?;
            (Some(tag), keys)
        } else {
            let tag = response.headers().get(ETAG).cloned();
            (tag, body::<Set>(response, 256 << 10).await?.0.keys)
        };
        let mut seen = BTreeSet::new();
        if keys.iter().any(|k| !seen.insert(&k.kid)) {
            return Err(DENIED);
        }
        let index = keys.iter().position(|k| k.kid == kid).ok_or(DENIED)?;
        let key = keys.swap_remove(index);
        if let Some(tag) = etag {
            keys.push(key.clone());
            self.cache = Some((tag, keys));
        }
        Ok(key)
    }

    pub async fn exchange(
        &mut self,
        http: &Http,
        mode: AccessMode,
        project: &Id,
        work: &std::path::Path,
    ) -> Result<String> {
        let role = IdentityRole::Lifecycle;
        let identity = self.identity(role, project)?;
        http.oidc(&self.issuer)?;
        let assertion = crate::private_file(work, "subject.jwt")?;
        let assertion = assertion.trim();
        let (message, signature) = assertion.rsplit_once('.').ok_or(DENIED)?;
        let (head, payload) = message.split_once('.').ok_or(DENIED)?;
        let h: Header = segment(head)?;
        let c: Claims = segment(payload)?;
        let now = now_ms()? / 1000;
        if h.kid.is_empty()
            || !h.crit.is_empty()
            || !matches!(h.alg.as_str(), "ES256" | "RS256")
            || c.iss != self.issuer
            || c.sub != identity.subject
            || c.aud != identity.audience
            || c.project_id != project.as_str()
            || c.role.is_some_and(|r| r != role)
            || c.exp <= now
            || c.nbf.is_some_and(|n| n > now)
        {
            return Err(DENIED);
        }
        let account = format!(
            "{}@{}.iam.gserviceaccount.com",
            identity.account.as_str(),
            project.as_str()
        );
        let signature = decode(signature)?;
        let key = self.key(http, &h.kid).await?;
        let now = now_ms()? / 1000;
        if c.exp <= now {
            return Err(DENIED);
        }
        key.verify(&h.alg, message.as_bytes(), &signature, now)?;

        let sts: Sts = post(
            http.client.post(http.api("sts", "v1/token")?),
            json!({
                "grantType":"urn:ietf:params:oauth:grant-type:token-exchange",
                "audience":c.aud, "scope":CLOUD, "requestedTokenType":ACCESS,
                "subjectTokenType":JWT, "subjectToken":assertion
            }),
        )
        .await?;
        if sts.expires_in == 0
            || sts.access_token.trim().is_empty()
            || !sts.token_type.eq_ignore_ascii_case("Bearer")
            || sts.issued_token_type != ACCESS
        {
            return Err(DENIED);
        }
        let path = format!("v1/projects/-/serviceAccounts/{account}:generateAccessToken");
        let scope = match mode {
            AccessMode::Inventory => format!("{CLOUD}.read-only"),
            AccessMode::Lifecycle => CLOUD.to_owned(),
        };
        let access: Access = post(
            http.client
                .post(http.api("iamcredentials", &path)?)
                .bearer_auth(sts.access_token),
            json!({"scope":[scope],"lifetime":"600s"}),
        )
        .await?;
        if access.token.trim().is_empty() {
            return Err(DENIED);
        }
        Ok(access.token)
    }
}
