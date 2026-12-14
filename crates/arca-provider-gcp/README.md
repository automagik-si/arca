# arca-provider-gcp

Install the executable and an `arca-provider-gcp.toml` manifest together. Pin
the binary digest in both the manifest and the signed host policy. The test
fixture in `tests/support/mod.rs` builds a complete manifest and grant.

Use a separate, private working directory (0700) per session. The host clears
the child environment. Supply two files owned by the directory owner (0600).

* `gcp.json` pins the v1 `scope`, `purpose`, `policy_rev`, `federation` and
  optional `rates` at initialization. The provider account is the project ID.
  The federation specifies `issuer`, `jwks_uri`, `role` and two identity objects,
  `lifecycle` and `runtime`. Each binds a project, service account local name
  (`account`), subject and audience. The JWT audience is the STS provider
  resource name. Use distinct projects, subjects and audiences.
* `subject.jwt` contains one short-lived ES256 or RS256 assertion. Replace
  this file atomically to renew the grant. Each read verifies the signature,
  issuer, subject, audience, `project_id`, expiry and any `nbf` or `role`.
  Only lifecycle grants authorize these methods.

The optional `test_loopback` socket address redirects all Google APIs to the
same loopback fixture. Both issuer and JWKS must then use that origin.

Discovery returns ordered observations. Poll with the snapshot digest.
Full scans treat a disabled Cloud Run or Cloud SQL API as empty only
when the initial list returns a 403 with `PERMISSION_DENIED` and
`SERVICE_DISABLED`. IAM denials, missing dependencies and failed
targeted reads still invalidate the result. Source names become digest IDs and
revision digests cover the selected resource facts. Database, user and
service nodes depend on their SQL instance. When converting observations
to planner resources, set `shared` for `cloud-sql-shared`. Discovery never
asserts ownership.

A rate is an expiring estimate for one spec digest, region and product.
Use `run_cpu`, `run_gpu`, `regional_gpu`, `e2` or `c4a`. Supply measured
quota, completion time and gross compute, transfer and overhead totals.
Each amount uses `currencyCode`, string `units` and integer `nanos`. Only
a verified credit amount, including explicit zero, permits an effective
price. See the `rate` fixture for the exact fields.

## Native lifecycle library

The stdio session remains read-only. A synchronous journal host can use
`lifecycle::GcpLifecycleBroker` with the same private directory and a separate
trusted Ed25519 image signing public key.

1. Pin the OCI digest in the verified policy's endpoint revision or host image.
   Sign the bytes of `Intent::attestation()` for the exact image reference and
   optional project-local boot image. A VM boot image must provide Docker,
   startup script support, registry access and any required GPU drivers.
2. Use `Intent::op_id()` as the proposal operation ID. Reserve the proposal,
   bind the card arguments, verified policy, intent and signature, then call
   `Journal::dispatch` with the owner's passkey approval.
3. Keep the creation ID and latest external ID and fence as `Owner`. Scaling
   updates the original service. Release uses its observed inventory key.
   Keep the same broker for reconciliation while release is pending.

After restart, rebinding the original inputs permits readback without another
create. A restored binding cannot authorize deletion. If cleanup still needs
writes, obtain another approved release. The journal keeps the hold until
readback establishes absence. See `tests/lifecycle.rs` for offline examples.
