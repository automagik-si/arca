# Roadmap

## Q1 2027

**Per-Workload Short-Lived OAuth WAG Identity Bridge for Firecracker `Role::App` Services** (#528)

Use an OAuth JWT-bearer grant for workload identity (WIMSE-aligned) with the `oauth-wag+jwt` type
defined in `draft-carleton-workload-authz-grant-02`.
A local identity socket inside each Firecracker `Role::App` microVM will relay grant requests to
a host-side Workload Identity Provider, which signs short-lived workload JWT grants bound to an
immutable workload ID and its tenant partition. No signing key enters the guest microVM.
Under WAG §6.3, use a per-tenant issuer or require an exact tenant claim match when tenants share
an issuer.

Tenant services will exchange these grants for access tokens to authenticate to external MCP and LLM
gateways without mounting long-lived static credentials in `.env` or other secret files.

Arca WebAuthn Passkey approval cards remain the mandatory human decision gate for the infrastructure and privilege changes an assistant proposes; a workload grant never approves a card or routes around one.
