# arca-witness image

The image runs the standalone Eco-Witness for HA lease quorum. It ships with
zero tenant data or embedded secrets and uses less than 4 MiB of private memory
with a recommended cgroup limit of 32 MiB. Mount persistent storage at
`/data` to keep the witness identity and lease state across container restarts.

The Debian trixie slim base is pinned by multi-platform digest. The build
verifies the Arca `0.105.0` release binary against its pinned SHA-256 for
`linux/amd64` or `linux/arm64`. The runtime includes CA certificates for iroh
relay TLS.

## Build and validate locally

Run from the repository root with Docker and Buildx available.

```sh
docker buildx build --platform linux/amd64 --load --tag arca-witness:smoke images/arca-witness
sh images/arca-witness/smoke-test.sh arca-witness:smoke
```

The smoke test runs a local-only witness with container networking disabled.
It checks the release version, CA bundle, state directory, running status,
pairing link, and clean shutdown on `SIGTERM`.

## Publish and verify

The [`arca-witness image` workflow](../../.github/workflows/arca-witness-image.yml)
builds and smoke-tests the native image on pull requests to `dev`. On pushes to
`dev` that change the image or workflow, or on manual runs from `dev`, a passing
smoke test allows the publish job to push `ghcr.io/automagik-si/arca-witness` for
`linux/amd64` and `linux/arm64`, tagged with the full Git commit SHA. The build
attaches BuildKit provenance and an SBOM. Cosign uses GitHub Actions OIDC to
sign the published image index by digest.

Copy the digest reference and verification command from the workflow run
summary. To verify with Cosign 3, replace `<digest>` with the published
`sha256:…` value.

```sh
cosign verify \
  --certificate-identity 'https://github.com/automagik-si/arca/.github/workflows/arca-witness-image.yml@refs/heads/dev' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  'ghcr.io/automagik-si/arca-witness@<digest>'
```

Use the verified digest reference when deploying the witness. For anonymous
pulls, a package admin can make the GHCR package public.
