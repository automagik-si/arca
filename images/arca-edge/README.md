# arca-edge image spike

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
until Arca supplies its generated configuration. Publishing to `ghcr.io` is
disabled for this spike. CI loads a native image for smoke testing and exports
the two-platform OCI archive to the runner's temporary directory.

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
