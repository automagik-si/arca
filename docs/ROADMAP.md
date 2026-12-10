# Roadmap

## Q1 2027

**Per-Workload Short-Lived OAuth WAG Identity Bridge for Firecracker `Role::App` Services** (#528)

Use `draft-carleton-workload-authz-grant` (`oauth-wag+jwt`) for WIMSE workload identity.
A local identity socket inside each Firecracker `Role::App` microVM will mint or proxy short-lived
workload JWT grants bound to an immutable workload ID and its tenant partition. Under WAG §6.3,
use a per-tenant issuer or require an exact tenant claim match when tenants share an issuer.

Tenant services will exchange these grants for access tokens to authenticate to external MCP and LLM
gateways without mounting long-lived static credentials in `.env` or other secret files.

Arca WebAuthn Passkey approval cards remain the mandatory human decision gate for infrastructure,
privilege, and secret changes.
