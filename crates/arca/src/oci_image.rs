//! HTTPS registry and local OCI layout transports for a digest-pinned OCI filesystem build.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca_mvm_engine::LaunchError;
use arca_mvm_engine::image::{
    BuiltImage, Cancel, FilesystemBuilder, ImageBuilder, ImageConfig, LayerSource, Platform,
    image_config,
};
use reqwest::{Client, Response, StatusCode, Url, header};
use rustix::fs::{Mode, OFlags, open, openat};
use serde::Deserialize;
use tokio::runtime::Handle;

const MAX_OCI_LAYOUT: u64 = 4096;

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
    builder: FilesystemBuilder,
    deadline: Instant,
) -> Result<(BuiltImage, ImageConfig), LaunchError> {
    let build = build_registry(reference, platform, images_dir, builder, Some(deadline));
    let (image, config) = tokio::time::timeout_at(deadline.into(), build)
        .await
        .map_err(|_| registry_error("activation deadline expired"))??;
    Ok((image, config.expect("requested OCI config")))
}

pub(crate) async fn build_local_workload(
    layout_dir: &Path,
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    deadline: Instant,
) -> Result<(BuiltImage, ImageConfig), LaunchError> {
    let build = build_local(
        layout_dir,
        reference,
        platform,
        images_dir,
        FilesystemBuilder::default(),
        true,
    );
    let (image, config) = tokio::time::timeout_at(deadline.into(), build)
        .await
        .map_err(|_| local_error("activation deadline expired"))??;
    Ok((image, config.expect("requested OCI config")))
}

async fn build_local(
    layout_dir: &Path,
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    builder: FilesystemBuilder,
    read_config: bool,
) -> Result<(BuiltImage, Option<ImageConfig>), LaunchError> {
    let (_, _, digest) = parse_reference(reference)?;
    let layout_dir = layout_dir.to_owned();
    build_with_source(
        digest,
        platform,
        images_dir,
        builder,
        read_config,
        move || LocalOciDir::open(&layout_dir),
        local_error,
    )
    .await
}

fn parse_reference(reference: &str) -> Result<(Url, String, String), LaunchError> {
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
    Ok((base, repository.to_owned(), digest.to_owned()))
}

async fn build_with_source<S: LayerSource + Send + 'static>(
    digest: String,
    platform: Platform<'_>,
    images_dir: PathBuf,
    builder: FilesystemBuilder,
    read_config: bool,
    source_fn: impl FnOnce() -> Result<S, LaunchError> + Send + 'static,
    join_error: impl FnOnce(tokio::task::JoinError) -> LaunchError,
) -> Result<(BuiltImage, Option<ImageConfig>), LaunchError> {
    let (os, architecture, variant) = (
        platform.os.to_owned(),
        platform.architecture.to_owned(),
        platform.variant.map(str::to_owned),
    );
    tokio::task::spawn_blocking(move || {
        let source = source_fn()?;
        let platform = Platform {
            os: &os,
            architecture: &architecture,
            variant: variant.as_deref(),
        };
        let config = read_config
            .then(|| image_config(&source, &digest, &platform))
            .transpose()?;
        let image = builder.build(&source, &digest, &platform, &images_dir)?;
        Ok((image, config))
    })
    .await
    .map_err(join_error)?
}

async fn build_registry(
    reference: &str,
    platform: Platform<'_>,
    images_dir: PathBuf,
    builder: FilesystemBuilder,
    deadline: Option<Instant>,
) -> Result<(BuiltImage, Option<ImageConfig>), LaunchError> {
    let (base, repository, digest) = parse_reference(reference)?;
    let source = Registry {
        client: registry_client()?,
        runtime: Handle::current(),
        base,
        scope: format!("repository:{repository}:pull"),
        token: Mutex::new(None),
        deadline,
        cancel: builder.cancel.clone(),
    };
    build_with_source(
        digest,
        platform,
        images_dir,
        builder,
        deadline.is_some(),
        move || Ok(source),
        registry_error,
    )
    .await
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

fn local_error(error: impl std::fmt::Display) -> LaunchError {
    LaunchError(format!("local OCI dir: {error}"))
}

struct LocalOciDir {
    sha256: OwnedFd,
}

impl LocalOciDir {
    fn open(dir: &Path) -> Result<Self, LaunchError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct OciLayout {
            image_layout_version: String,
        }
        let root = open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(local_error)?;
        let layout_file = File::from(
            openat(
                &root,
                "oci-layout",
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(local_error)?,
        );
        if !layout_file.metadata().map_err(local_error)?.is_file() {
            return Err(local_error("oci-layout is not a regular file"));
        }
        let mut bytes = Vec::new();
        layout_file
            .take(MAX_OCI_LAYOUT + 1)
            .read_to_end(&mut bytes)
            .map_err(local_error)?;
        if bytes.len() as u64 > MAX_OCI_LAYOUT {
            return Err(local_error("oci-layout is too large"));
        }
        let layout: OciLayout = serde_json::from_slice(&bytes).map_err(local_error)?;
        if layout.image_layout_version != "1.0.0" {
            return Err(local_error(format!(
                "unsupported oci-layout version {}",
                layout.image_layout_version
            )));
        }
        let blobs = openat(
            &root,
            "blobs",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(local_error)?;
        let sha256 = openat(
            &blobs,
            "sha256",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(local_error)?;
        Ok(Self { sha256 })
    }

    fn open_blob(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        if !arca_fc_agent::is_digest(digest) {
            return Err(local_error(
                "expected a pinned lowercase SHA-256 OCI digest",
            ));
        }
        let file = File::from(
            openat(
                &self.sha256,
                &digest[7..],
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(local_error)?,
        );
        if !file.metadata().map_err(local_error)?.is_file() {
            return Err(local_error("OCI blob is not a regular file"));
        }
        Ok(Box::new(file))
    }
}

impl LayerSource for LocalOciDir {
    fn manifest(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        self.open_blob(digest)
    }

    fn blob(&self, digest: &str) -> Result<Box<dyn Read + '_>, LaunchError> {
        self.open_blob(digest)
    }
}

struct Registry {
    client: Client,
    runtime: Handle,
    base: Url,
    scope: String,
    token: Mutex<Option<String>>,
    deadline: Option<Instant>,
    cancel: Cancel,
}

impl Registry {
    /// Waits for `answer`, however long a silent registry takes, but not once the build is cancelled.
    fn wait<T>(&self, answer: impl Future<Output = T>) -> io::Result<T> {
        self.runtime.block_on(async {
            let mut answer = std::pin::pin!(answer);
            loop {
                self.cancel.check()?;
                let turn = tokio::time::timeout(Duration::from_millis(500), &mut answer);
                if let Ok(answer) = turn.await {
                    return Ok(answer);
                }
            }
        })
    }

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
                // One layer of a model server can be most of its image: the build's own deadline, when it has one, is
                // what ends a slow download.
                .timeout(self.timeout(Duration::from_secs(2 * 3600))?);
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
        let response = self
            .wait(self.get(kind, digest, accept))
            .map_err(registry_error)??;
        Ok(Box::new(RegistryReader {
            registry: self,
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
    registry: &'a Registry,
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
                .registry
                .wait(self.response.chunk())?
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
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    use serde_json::json;
    use sha2::{Digest as _, Sha256};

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

    const LINUX_AMD64: Platform<'static> = Platform {
        os: "linux",
        architecture: "amd64",
        variant: None,
    };

    const LINUX_ARM64: Platform<'static> = Platform {
        os: "linux",
        architecture: "arm64",
        variant: None,
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("arca-{prefix}-{:016x}", getrandom::u64().unwrap()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sha256_digest(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    fn minimal_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, body) in entries {
            let mut header = [0_u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..108].copy_from_slice(b"0000644\0");
            header[108..116].copy_from_slice(b"0000000\0");
            header[116..124].copy_from_slice(b"0000000\0");
            header[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
            header[136..148].copy_from_slice(b"00000000000\0");
            header[148..156].fill(b' ');
            header[156] = b'0';
            header[257..265].copy_from_slice(b"ustar\x0000");
            let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(body);
            tar.resize(tar.len().next_multiple_of(512), 0);
        }
        tar.resize(tar.len() + 1024, 0);
        tar
    }

    fn write_blob(layout: &Path, bytes: &[u8]) -> String {
        let digest = sha256_digest(bytes);
        fs::write(layout.join("blobs/sha256").join(&digest[7..]), bytes).unwrap();
        digest
    }

    fn init_layout(layout: &Path) {
        fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
        fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
    }

    fn write_image(
        layout: &Path,
        user: &str,
        entrypoint: &str,
        file_name: &str,
        file_body: &[u8],
    ) -> (String, String, Vec<u8>, Vec<u8>) {
        let layer = minimal_tar(&[(file_name, file_body)]);
        let layer_digest = write_blob(layout, &layer);
        let config = json!({
            "config": {
                "User": user,
                "Entrypoint": [entrypoint],
                "Cmd": ["--serve"],
                "Env": ["FOO=bar"],
                "WorkingDir": "/app",
            }
        })
        .to_string()
        .into_bytes();
        let config_digest = write_blob(layout, &config);
        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": layer.len(),
            }],
        })
        .to_string()
        .into_bytes();
        let manifest_digest = write_blob(layout, &manifest);
        (manifest_digest, layer_digest, manifest, layer)
    }

    fn squashfs_builder(dir: &Path) -> FilesystemBuilder {
        let script = dir.join("mock-mksquashfs");
        if !script.exists() {
            fs::write(&script, "#!/bin/sh\nset -eu\ncat > \"$2\"\n").unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        FilesystemBuilder {
            prefer_erofs: false,
            mksquashfs: script,
            ..FilesystemBuilder::default()
        }
    }

    #[tokio::test]
    async fn local_oci_dir_builds_and_caches_squashfs() {
        let temp = TempDir::new("local-oci");
        let layout = temp.0.join("layout");
        let images = temp.0.join("images");
        init_layout(&layout);
        let (manifest_digest, _, _, _) =
            write_image(&layout, "1000:1000", "/bin/app", "hello.txt", b"hello");
        let reference = format!("registry.invalid/org/app@{manifest_digest}");

        let (first, config) = build_local(
            &layout,
            &reference,
            LINUX_AMD64,
            images.clone(),
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap();
        let expected_name = format!("{}.v1.squashfs", &manifest_digest[7..]);
        assert_eq!(first.path.file_name().unwrap(), expected_name.as_str());
        let meta1 = fs::symlink_metadata(&first.path).unwrap();
        assert_eq!(meta1.permissions().mode() & 0o7777, 0o444);

        let config = config.expect("requested config");
        assert_eq!(config.user, "1000:1000");
        assert_eq!(config.entrypoint, Some(vec!["/bin/app".to_owned()]));
        assert_eq!(config.cmd, Some(vec!["--serve".to_owned()]));
        assert_eq!(config.env, Some(vec!["FOO=bar".to_owned()]));
        assert_eq!(config.working_dir, "/app");

        let (second, _) = build_local(
            &layout,
            &reference,
            LINUX_AMD64,
            images,
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap();
        assert_eq!(second.path, first.path);
        let meta2 = fs::symlink_metadata(&second.path).unwrap();
        assert_eq!(meta2.ino(), meta1.ino());
        assert_eq!(meta2.modified().unwrap(), meta1.modified().unwrap());
    }

    #[tokio::test]
    async fn an_image_that_unpacks_to_more_than_the_builders_limit_is_refused() {
        let temp = TempDir::new("local-oci-limit");
        let layout = temp.0.join("layout");
        init_layout(&layout);
        let (manifest_digest, _, _, _) =
            write_image(&layout, "1000:1000", "/bin/app", "hello.txt", b"hello");
        let reference = format!("registry.invalid/org/app@{manifest_digest}");
        let build = async |bytes| {
            let mut builder = squashfs_builder(&temp.0);
            builder.limits.bytes = bytes;
            let images = temp.0.join("images");
            build_local(&layout, &reference, LINUX_AMD64, images, builder, false).await
        };
        let refused = build(100).await.unwrap_err();
        assert!(refused.0.contains("exceed the byte limit"), "{refused}");
        // Nothing of it stays on the disk.
        assert_eq!(fs::read_dir(temp.0.join("images")).unwrap().count(), 0);
        build(1 << 20).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_registry_does_not_hold_a_cancelled_build() {
        let cancel = Cancel::default();
        let registry = Registry {
            client: registry_client().unwrap(),
            runtime: Handle::current(),
            base: Url::parse("https://registry.invalid/v2/").unwrap(),
            scope: String::new(),
            token: Mutex::new(None),
            deadline: None,
            cancel: cancel.clone(),
        };
        let (answered, first) = tokio::sync::oneshot::channel();
        let (ended, end) = tokio::sync::oneshot::channel();
        // Not one of the runtime's own threads: it waits for those when the test is over, for ever if it must.
        std::thread::spawn(move || {
            answered.send(registry.wait(async { 7 }).unwrap()).unwrap();
            ended.send(registry.wait(std::future::pending::<()>()))
        });
        assert_eq!(first.await.unwrap(), 7);
        cancel.cancel();
        let end = tokio::time::timeout(Duration::from_secs(60), end).await;
        assert!(end.expect("it never ended").unwrap().is_err());
    }

    #[tokio::test]
    async fn local_oci_dir_selects_platform_from_index() {
        let temp = TempDir::new("local-oci-index");
        let layout = temp.0.join("layout");
        let images = temp.0.join("images");
        init_layout(&layout);
        let (amd64_digest, _, amd64_manifest, _) =
            write_image(&layout, "100:100", "/bin/amd64", "arch", b"amd64");
        let (arm64_digest, _, arm64_manifest, _) =
            write_image(&layout, "200:200", "/bin/arm64", "arch", b"arm64");
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": amd64_digest,
                    "size": amd64_manifest.len(),
                    "platform": { "os": "linux", "architecture": "amd64" },
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": arm64_digest,
                    "size": arm64_manifest.len(),
                    "platform": { "os": "linux", "architecture": "arm64" },
                },
            ],
        })
        .to_string()
        .into_bytes();
        let index_digest = write_blob(&layout, &index);
        let reference = format!("registry.invalid/org/app@{index_digest}");

        let (image, config) = build_local(
            &layout,
            &reference,
            LINUX_ARM64,
            images.clone(),
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap();
        let expected_name = format!("{}.v1.squashfs", &arm64_digest[7..]);
        assert_eq!(image.path.file_name().unwrap(), expected_name.as_str());
        assert_eq!(
            config.unwrap().entrypoint,
            Some(vec!["/bin/arm64".to_owned()])
        );

        let missing = build_local(
            &layout,
            &reference,
            Platform {
                os: "linux",
                architecture: "riscv64",
                variant: None,
            },
            images,
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap_err();
        assert!(missing.0.contains("no manifest for the requested platform"));
    }

    #[tokio::test]
    async fn local_oci_dir_rejects_tampered_blob_and_manifest() {
        let temp = TempDir::new("local-oci-tamper");
        let layout = temp.0.join("layout");
        init_layout(&layout);
        let (manifest_digest, layer_digest, mut manifest, mut layer) =
            write_image(&layout, "0:0", "/bin/app", "hello.txt", b"hello");
        let reference = format!("registry.invalid/org/app@{manifest_digest}");

        layer[512] ^= 0xff;
        fs::write(layout.join("blobs/sha256").join(&layer_digest[7..]), &layer).unwrap();
        let err = build_local(
            &layout,
            &reference,
            LINUX_AMD64,
            temp.0.join("images-layer"),
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("digest mismatch"), "{err:?}");

        manifest[0] = b' ';
        fs::write(
            layout.join("blobs/sha256").join(&manifest_digest[7..]),
            &manifest,
        )
        .unwrap();
        let err = build_local(
            &layout,
            &reference,
            LINUX_AMD64,
            temp.0.join("images-manifest"),
            squashfs_builder(&temp.0),
            true,
        )
        .await
        .unwrap_err();
        assert!(err.0.contains("digest mismatch"), "{err:?}");
    }

    #[tokio::test]
    async fn local_oci_dir_rejects_symlinks() {
        let temp = TempDir::new("local-oci-symlink");

        // Symlinked blob
        let layout = temp.0.join("blob-layout");
        init_layout(&layout);
        let (manifest_digest, layer_digest, _, layer) =
            write_image(&layout, "0:0", "/bin/app", "hello.txt", b"hello");
        let external = temp.0.join("external-layer");
        fs::write(&external, &layer).unwrap();
        let blob_path = layout.join("blobs/sha256").join(&layer_digest[7..]);
        fs::remove_file(&blob_path).unwrap();
        symlink(&external, &blob_path).unwrap();
        assert!(
            build_local(
                &layout,
                &format!("registry.invalid/org/app@{manifest_digest}"),
                LINUX_AMD64,
                temp.0.join("images"),
                squashfs_builder(&temp.0),
                true,
            )
            .await
            .is_err()
        );

        // Symlinked oci-layout
        let layout = temp.0.join("marker-layout");
        init_layout(&layout);
        let external_layout = temp.0.join("external-oci-layout");
        fs::write(&external_layout, r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        fs::remove_file(layout.join("oci-layout")).unwrap();
        symlink(&external_layout, layout.join("oci-layout")).unwrap();
        assert!(LocalOciDir::open(&layout).is_err());

        // Symlinked blobs directory
        let layout = temp.0.join("blobs-dir-layout");
        init_layout(&layout);
        let external_blobs = temp.0.join("external-blobs");
        fs::create_dir_all(external_blobs.join("sha256")).unwrap();
        fs::remove_dir_all(layout.join("blobs")).unwrap();
        symlink(&external_blobs, layout.join("blobs")).unwrap();
        assert!(LocalOciDir::open(&layout).is_err());
        // Symlinked blobs/sha256 directory
        let layout = temp.0.join("sha256-dir-layout");
        init_layout(&layout);
        let external_sha256 = temp.0.join("external-sha256");
        fs::create_dir_all(&external_sha256).unwrap();
        fs::remove_dir_all(layout.join("blobs/sha256")).unwrap();
        symlink(&external_sha256, layout.join("blobs/sha256")).unwrap();
        assert!(LocalOciDir::open(&layout).is_err());

        // Non-regular files (FIFOs) must be rejected without blocking on open.
        let layout = temp.0.join("fifo-layout");
        init_layout(&layout);
        let fifo_digest = sha256_digest(b"fifo");
        let fifo_blob = layout.join("blobs/sha256").join(&fifo_digest[7..]);
        let fifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo_blob)
            .status()
            .is_ok_and(|status| status.success());
        if fifo_ok {
            let source = LocalOciDir::open(&layout).unwrap();
            assert!(source.blob(&fifo_digest).is_err());

            let marker_fifo = temp.0.join("fifo-marker-layout");
            fs::create_dir_all(marker_fifo.join("blobs/sha256")).unwrap();
            let status = std::process::Command::new("mkfifo")
                .arg(marker_fifo.join("oci-layout"))
                .status()
                .unwrap();
            assert!(status.success());
            assert!(LocalOciDir::open(&marker_fifo).is_err());
        }
    }

    #[test]
    fn local_oci_dir_rejects_missing_or_invalid_layout() {
        let temp = TempDir::new("local-oci-layout");

        let missing = temp.0.join("missing");
        fs::create_dir_all(missing.join("blobs/sha256")).unwrap();
        assert!(LocalOciDir::open(&missing).is_err());

        let wrong_version = temp.0.join("wrong-version");
        init_layout(&wrong_version);
        fs::write(
            wrong_version.join("oci-layout"),
            r#"{"imageLayoutVersion":"2.0.0"}"#,
        )
        .unwrap();
        assert!(LocalOciDir::open(&wrong_version).is_err());

        let oversized = temp.0.join("oversized");
        init_layout(&oversized);
        fs::write(oversized.join("oci-layout"), vec![b' '; 4097]).unwrap();
        assert!(LocalOciDir::open(&oversized).is_err());
    }

    #[tokio::test]
    async fn local_oci_dir_rejects_unpinned_or_invalid_reference() {
        let temp = TempDir::new("local-oci-ref");
        let layout = temp.0.join("layout");
        init_layout(&layout);
        let images = temp.0.join("images");
        let digest = sha256_digest(b"x");

        for bad in [
            "ghcr.io/org/app:latest".to_owned(),
            "ghcr.io/org/app@sha256:abcd".to_owned(),
            format!("ghcr.io/Org/app@{digest}"),
            format!("app@{digest}"),
        ] {
            assert!(
                build_local(
                    &layout,
                    &bad,
                    LINUX_AMD64,
                    images.clone(),
                    squashfs_builder(&temp.0),
                    true,
                )
                .await
                .is_err(),
                "expected {bad} to be rejected"
            );
        }
    }
}
