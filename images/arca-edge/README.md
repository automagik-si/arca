# arca-edge image

The image builds Caddy `v2.11.9` with `github.com/caddy-dns/cloudflare`
`v0.2.4` and `github.com/tailscale/caddy-tailscale`
`v0.0.0-20260826180304-de41b249af4f`. Go `1.26.8` and `xcaddy` `v0.4.7`
build static binaries for `linux/amd64` and `linux/arm64` without Go module
replacements. The Go builder and Alpine `3.23.4` runtime are pinned by
multi-platform image digest.

## Build and validate locally

Run from the repository root with Docker and Buildx available.

```sh
docker buildx build --load --tag arca-edge:spike images/arca-edge
sh images/arca-edge/smoke-test.sh arca-edge:spike
docker image rm arca-edge:spike
```

The smoke test checks the exact module IDs `dns.providers.cloudflare` and
`tailscale`, the Alpine runtime tools, and Caddyfile validation with container
networking disabled. The image boots with a simple HTTP response on `:8080`
until Arca supplies its generated configuration. The PR spike workflow loads a
native image for smoke testing and exports a two-platform OCI archive locally.

## Publish and verify

The [`arca-edge image` workflow](../../.github/workflows/arca-edge-image.yml)
runs when image or workflow files change on `dev`. It can also run manually by
selecting `dev` in GitHub Actions. After the native smoke test passes, it
publishes `ghcr.io/automagik-si/arca-edge` for `linux/amd64` and `linux/arm64`
under the full Git commit SHA tag, with BuildKit provenance and an SBOM. Cosign
uses GitHub Actions OIDC to sign the published image index by digest.

Copy the digest reference and `cosign verify` command from the workflow run
summary. To verify with Cosign 3, replace `<digest>` with the published
`sha256:…` value.

```sh
cosign verify \
  --certificate-identity 'https://github.com/automagik-si/arca/.github/workflows/arca-edge-image.yml@refs/heads/dev' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  'ghcr.io/automagik-si/arca-edge@<digest>'
```

Use the verified `ghcr.io/automagik-si/arca-edge@sha256:…` reference when
configuring Arca. GitHub creates the package with private visibility. A package
admin can make it public in the package settings to allow anonymous pulls.

## Tri-mode Caddyfile

[`sample.Caddyfile`](sample.Caddyfile) uses a named LAN site on `:443` with the
Cloudflare ACME DNS challenge and the PROXY protocol wrapper before TLS. The
wrapper applies to the LAN listener. The tunnel site uses plain HTTP on `:8080`.
Supply the LAN certificate name through `ARCA_EDGE_LAN_NAME` and the upstream
dial address through `ARCA_EDGE_UPSTREAM` when using the sample with real traffic.

The validated `tsnet` configuration is a named node in the global options block
and a site bound to that same name. The node stores its state directly under
`/data/tsnet`. Both the Tailnet and tunnel proxies use `flush_interval -1` for
streaming.

```caddyfile
{
	tailscale {
		edge {
			state_dir /data/tsnet
		}
	}
}

:443 {
	bind tailscale/edge
	tls {
		get_certificate tailscale
	}
	reverse_proxy {env.ARCA_EDGE_UPSTREAM} {
		flush_interval -1
	}
}
```

Validation loads the TLS and proxy configuration without enrolling a Tailnet
node, issuing certificates, or opening listeners.
