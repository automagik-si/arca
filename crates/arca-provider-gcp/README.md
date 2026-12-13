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
A failed facet invalidates the scan. Source names become digest IDs and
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
