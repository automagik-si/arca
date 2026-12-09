//! HTTPS transport for a digest-pinned OCI filesystem build.

use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca_mvm_engine::LaunchError;
use arca_mvm_engine::image::{
    BuiltImage, FilesystemBuilder, ImageBuilder, ImageConfig, LayerSource, Platform, image_config,
};
use reqwest::{Client, Response, StatusCode, Url, header};
use serde::Deserialize;
use tokio::runtime::Handle;

const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, \
    application/vnd.docker.distribution.manifest.list.v2+json";

/// Fetch a pinned OCI image from a public distribution registry. The build
/// and blob readers run on a blocking thread so neither the image tools nor
/// disk writes block Tokio.
pub async fn build_registry_image(
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    builder: FilesystemBuilder,
) -> Result<BuiltImage, LaunchError> {
    build_registry(reference, platform, images_dir, builder, None)
        .await
        .map(|(image, _)| image)
}

pub(crate) async fn build_registry_workload(
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    deadline: Instant,
) -> Result<(BuiltImage, ImageConfig), LaunchError> {
    let build = build_registry(
        reference,
        platform,
        images_dir,
        FilesystemBuilder::default(),
        Some(deadline),
    );
    let (image, config) = tokio::time::timeout_at(deadline.into(), build)
        .await
        .map_err(|_| registry_error("activation deadline expired"))??;
    Ok((image, config.expect("requested OCI config")))
}

async fn build_registry(
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    builder: FilesystemBuilder,
    deadline: Option<Instant>,
) -> Result<(BuiltImage, Option<ImageConfig>), LaunchError> {
    let (location, digest) = reference.split_once('@').ok_or_else(invalid_reference)?;
    let (registry, repository) = location.split_once('/').ok_or_else(invalid_reference)?;
    // OCI references use docker.io as the canonical name for Docker Hub.
    let registry = if registry == "docker.io" {
        "registry-1.docker.io"
    } else {
        registry
    };
    let mut base =
        Url::parse(&format!("https://{registry}/v2/")).map_err(|_| invalid_reference())?;
    if !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/v2/"
        || base.query().is_some()
        || base.fragment().is_some()
        || !repository.split('/').all(valid_component)
        || !arca_fc_agent::is_digest(digest)
    {
        return Err(invalid_reference());
    }
    base.path_segments_mut()
        .map_err(|()| invalid_reference())?
        .pop_if_empty()
        .extend(repository.split('/'));
    let source = Registry {
        client: registry_client()?,
        runtime: Handle::current(),
        base,
        scope: format!("repository:{repository}:pull"),
        token: Mutex::new(None),
        deadline,
    };
    let digest = digest.to_owned();
    let (os, architecture, variant) = (
        platform.os.to_owned(),
        platform.architecture.to_owned(),
        platform.variant.map(str::to_owned),
    );
    tokio::task::spawn_blocking(move || {
        let platform = Platform {
            os: &os,
            architecture: &architecture,
            variant: variant.as_deref(),
        };
        let config = deadline
            .is_some()
            .then(|| image_config(&source, &digest, &platform))
            .transpose()?;
        let image = builder.build(&source, &digest, &platform, &images_dir)?;
        Ok((image, config))
    })
    .await
    .map_err(registry_error)?
}

fn registry_client() -> Result<Client, LaunchError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(registry_error)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .user_agent(concat!("arca-oci/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(registry_error)
}

fn valid_component(part: &str) -> bool {
    part.as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && part.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
}

fn invalid_reference() -> LaunchError {
    LaunchError("expected registry/repository@sha256:<digest>".into())
}

fn registry_error(error: impl std::fmt::Display) -> LaunchError {
    LaunchError(format!("OCI registry: {error}"))
}

struct Registry {
    client: Client,
    runtime: Handle,
    base: Url,
    scope: String,
    token: Mutex<Option<String>>,
    deadline: Option<Instant>,
}

impl Registry {
    fn timeout(&self, maximum: Duration) -> Result<Duration, LaunchError> {
        self.deadline.map_or(Ok(maximum), |deadline| {
            arca_mvm_engine::workload::remaining(deadline).map(|remaining| remaining.min(maximum))
        })
    }

    async fn get(&self, kind: &str, digest: &str, accept: &str) -> Result<Response, LaunchError> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| invalid_reference())?
            .extend([kind, digest]);
        let request = |token: Option<&str>| -> Result<_, LaunchError> {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, accept)
                .timeout(self.timeout(Duration::from_secs(600))?);
            Ok(match token {
                Some(token) => request.bearer_auth(token),
                None => request,
            })
        };
        let token = self
            .token
            .lock()
            .map_err(|_| registry_error("token lock"))?
            .clone();
        let response = request(token.as_deref())?
            .send()
            .await
            .map_err(|error| registry_error(error.without_url()))?;
        let response = if response.status() == StatusCode::UNAUTHORIZED {
            let challenge = response
                .headers()
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| registry_error("expected a bearer challenge"))?;
            let token = self.bearer(challenge).await?;
            let response = request(Some(&token))?
                .send()
                .await
                .map_err(|error| registry_error(error.without_url()))?;
            *self
                .token
                .lock()
                .map_err(|_| registry_error("token lock"))? = Some(token);
            response
        } else {
            response
        };
        if response.url().scheme() != "https" || !response.status().is_success() {
            return Err(registry_error(format!(
                "{kind} request returned {}",
                response.status()
            )));
        }
        Ok(response)
    }

    async fn bearer(&self, challenge: &str) -> Result<String, LaunchError> {
        #[derive(Deserialize)]
        struct Token {
            token: Option<String>,
            access_token: Option<String>,
        }
        let invalid = || registry_error("invalid bearer challenge");
        let (scheme, params) = challenge.split_once(' ').ok_or_else(invalid)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(invalid());
        }
        let param = |name: &str| {
            params.split(',').find_map(|param| {
                let (key, value) = param.trim().split_once('=')?;
                (key == name)
                    .then(|| value.strip_prefix('"')?.strip_suffix('"'))
                    .flatten()
            })
        };
        let mut realm = Url::parse(param("realm").ok_or_else(invalid)?).map_err(|_| invalid())?;
        if realm.scheme() != "https" || !realm.username().is_empty() || realm.password().is_some() {
            return Err(invalid());
        }
        if let Some(service) = param("service") {
            realm.query_pairs_mut().append_pair("service", service);
        }
        realm.query_pairs_mut().append_pair("scope", &self.scope);
        let response = self
            .client
            .get(realm)
            .timeout(self.timeout(Duration::from_secs(30))?)
            .send()
            .await
            .map_err(|error| registry_error(error.without_url()))?;
        if response.url().scheme() != "https" || !response.status().is_success() {
            return Err(registry_error(format!(
                "token request returned {}",
                response.status()
            )));
        }
        let mut response = response;
        let mut json = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| registry_error(error.without_url()))?
        {
            if json.len() + chunk.len() > 32 << 10 {
                return Err(registry_error("bearer token response is too large"));
            }
            json.extend_from_slice(&chunk);
        }
        let token: Token = serde_json::from_slice(&json).map_err(registry_error)?;
        token
            .token
            .or(token.access_token)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| registry_error("no bearer token in response"))
    }

    fn reader(
        &self,
        kind: &str,
        digest: &str,
        accept: &str,
    ) -> Result<Box<dyn Read + '_>, LaunchError> {
        let response = self.runtime.block_on(self.get(kind, digest, accept))?;
        Ok(Box::new(RegistryReader {
            runtime: &self.runtime,
            response,
            pending: vec![],
            offset: 0,
        }))
    }
}

impl LayerSource for Registry {
    fn manifest(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        self.reader("manifests", digest, MANIFEST_TYPES)
    }

    fn blob(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        self.reader("blobs", digest, "application/octet-stream")
    }
}

struct RegistryReader<'a> {
    runtime: &'a Handle,
    response: Response,
    pending: Vec<u8>,
    offset: usize,
}

impl Read for RegistryReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.offset == self.pending.len() {
            let Some(chunk) = self
                .runtime
                .block_on(self.response.chunk())
                .map_err(|error| io::Error::other(error.without_url()))?
            else {
                return Ok(0);
            };
            self.pending = chunk.to_vec();
            self.offset = 0;
        }
        let copied = (&self.pending[self.offset..]).read(out)?;
        self.offset += copied;
        Ok(copied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[tokio::test]
    #[ignore = "uses the public Workit registry and the system squashfs tools"]
    async fn pinned_workit_index_builds_the_amd64_root() {
        let directory = std::env::temp_dir().join(format!(
            "arca-workit-image-{:016x}",
            getrandom::u64().unwrap()
        ));
        fs::create_dir(&directory).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let image = build_registry_image(
            "ghcr.io/automagik-si/workit@sha256:24b00d43f589bd7f2635a55b6c2a505c98dc9b723d7e62358119b260aff943b2",
            Platform { os: "linux", architecture: "amd64", variant: None },
            directory,
            FilesystemBuilder { prefer_erofs: false, ..FilesystemBuilder::default() },
        ).await.unwrap();
        assert_eq!(
            image.path.file_name().unwrap(),
            "4107e78e1eff6d9994f495c2c86873385606418b1176bf1c4356acd549688d14.v1.squashfs"
        );
        let output = std::process::Command::new("unsquashfs")
            .arg("-ls")
            .arg(image.path)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|line| line == "squashfs-root/usr/local/bin/wk")
        );
    }
}
