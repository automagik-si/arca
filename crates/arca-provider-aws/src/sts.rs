//! The private configuration pins the lifecycle role and trust anchors.
//! Re-read the subject assertion on every operation.
use crate::{
    Failure, Result,
    aws::{Http, body, form},
    now_ms, xml,
};
use arca_kernel::desired::instant_ms;
use arca_provider::wire::Id;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::header::{ETAG, HeaderValue, IF_NONE_MATCH};
use ring::signature;
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::BTreeSet;

const DENIED: Failure = Failure::PolicyDenied;
pub enum AccessMode {
    ReadOnly,
    Lifecycle,
}

#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRole {
    Lifecycle,
    Runtime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    role_arn: String,
    allowed_regions: BTreeSet<Id>,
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
    account_id: Option<String>,
    region: Option<Id>,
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
    let bytes = decode(text)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| DENIED)?;
    if crate::forbidden(raw)
        || crate::forbidden(&crate::parse::<serde_json::Value>(raw)?.to_string())
    {
        return Err(DENIED);
    }
    crate::parse(raw)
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

pub struct Credentials {
    pub access: String,
    pub secret: String,
    pub token: String,
    pub expires_ms: u64,
}

pub fn account(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

fn valid_region(region: &Id) -> bool {
    let mut parts = region.as_str().split('-');
    let letters = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
    matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None) if a.len()==2 && letters(a) && letters(b)
            && !c.is_empty() && c.bytes().all(|v| v.is_ascii_digit()))
}

impl Federation {
    pub fn runtime_role(&self, scope: &Id, region: &Id) -> Result<&str> {
        self.identity(scope, region)?;
        if !self.runtime.allowed_regions.contains(region) {
            return Err(DENIED);
        }
        Ok(&self.runtime.role_arn)
    }

    fn identity(&self, scope: &Id, region: &Id) -> Result<&Identity> {
        let (l, r) = (&self.lifecycle, &self.runtime);
        let prefix = format!("arn:aws:iam::{}:role/", scope.as_str());
        if self.role != IdentityRole::Lifecycle
            || !account(scope.as_str())
            || !l.allowed_regions.contains(region)
            || l.role_arn.eq_ignore_ascii_case(&r.role_arn)
            || l.allowed_regions == r.allowed_regions
            || l.subject == r.subject
            || l.audience == r.audience
            || [l, r].iter().any(|i| {
                !i.role_arn.strip_prefix(&prefix).is_some_and(|name| {
                    (1..=64).contains(&name.len())
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
                }) || i.allowed_regions.is_empty()
                    || !i.allowed_regions.iter().all(valid_region)
                    || i.subject.trim().is_empty()
                    || i.audience.trim().is_empty()
            })
        {
            return Err(DENIED);
        }
        Ok(l)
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
            let set: Set =
                serde_json::from_slice(&body(response, 256 << 10).await?).map_err(|_| DENIED)?;
            (tag, set.keys)
        };
        let mut seen = BTreeSet::new();
        if keys
            .iter()
            .any(|k| k.kid.is_empty() || !seen.insert(&k.kid))
        {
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
        scope: &Id,
        region: &Id,
        work: &std::path::Path,
        mode: AccessMode,
    ) -> Result<Credentials> {
        let session = match mode {
            AccessMode::ReadOnly => "arca-inventory",
            AccessMode::Lifecycle => "arca-lifecycle",
        };
        let role = IdentityRole::Lifecycle;
        let identity = self.identity(scope, region)?;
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
            || c.account_id.as_deref().is_some_and(|v| v != scope.as_str())
            || c.region.as_ref().is_some_and(|v| v != region)
            || c.role.is_some_and(|r| r != role)
            || c.exp <= now
            || c.nbf.is_some_and(|n| n > now)
        {
            return Err(DENIED);
        }
        let signature = decode(signature)?;
        let key = self.key(http, &h.kid).await?;
        let now = now_ms()? / 1000;
        if c.exp <= now {
            return Err(DENIED);
        }
        key.verify(&h.alg, message.as_bytes(), &signature, now)?;

        let data = form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", &self.lifecycle.role_arn),
            ("RoleSessionName", session),
            ("WebIdentityToken", assertion),
        ]);
        let response = http
            .client
            .post(http.api("sts", region)?)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(data)
            .send()
            .await
            .map_err(|_| Failure::Incomplete)?;
        let doc = xml::parse(
            &body(response, 64 << 10).await?,
            "AssumeRoleWithWebIdentityResponse",
        )?;
        doc.only(&["AssumeRoleWithWebIdentityResult", "ResponseMetadata"])?;
        let result = doc.child("AssumeRoleWithWebIdentityResult")?;
        if let Some(user) = result.optional("AssumedRoleUser")? {
            let name = self.lifecycle.role_arn.rsplit_once('/').ok_or(DENIED)?.1;
            if user.text("Arn")?
                != format!(
                    "arn:aws:sts::{}:assumed-role/{name}/{session}",
                    scope.as_str()
                )
            {
                return Err(DENIED);
            }
        }
        let creds = result.child("Credentials")?;
        creds.only(&[
            "AccessKeyId",
            "SecretAccessKey",
            "SessionToken",
            "Expiration",
        ])?;
        let access = creds.text("AccessKeyId")?;
        let secret = creds.text("SecretAccessKey")?;
        let token = creds.text("SessionToken")?;
        let expires_ms = instant_ms(creds.text("Expiration")?).ok_or(DENIED)?;
        if !access.starts_with("ASIA")
            || !(16..=128).contains(&access.len())
            || !access
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || ![secret, token]
                .iter()
                .all(|v| v.bytes().all(|b| b.is_ascii_graphic()))
            || expires_ms <= now_ms()?
        {
            return Err(DENIED);
        }
        Ok(Credentials {
            access: access.to_owned(),
            secret: secret.to_owned(),
            token: token.to_owned(),
            expires_ms,
        })
    }
}
