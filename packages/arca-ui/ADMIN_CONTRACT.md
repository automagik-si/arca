# Stage 1 Admin Core API

Serve `dist/admin/index.html` at `/admin` and `/admin/`, the admin scripts and styles at `/admin/app.js` and `/admin/app.css`, and `dist/shared/*` at `/shared/*`. Serve all API routes below on the same HTTPS origin under `/admin/api`. The bundle is static. It uses the browser's cookie session and makes no background requests to the identity provider or a CDN.

## Session, errors, and writes

The UI calls `GET /session` first. An authenticated owner receives `{"data":{"role":"owner"}}`. Every API endpoint, including the log stream, independently verifies the session and owner role. All API responses use `Cache-Control: no-store`.

| HTTP | Meaning |
| --- | --- |
| 200 | Successful JSON read or write. JSON responses use `Content-Type: application/json` and the envelope `{"data":…}`. Lists expose `data.items` and return an empty array when there are no records. |
| 202 | A write was accepted asynchronously. The response uses the same JSON envelope. For writes, return an acknowledgement such as `{"data":{"accepted":true}}`. |
| 401 | Missing or expired session. Use `Unauthenticated` and optionally include `error.signInUrl` pointing to an HTTPS entry point on `id.automagik.si`. The user follows that link to start sign-in. The service handles session creation and the return to `/admin`. |
| 403 | Authenticated non-owner. Use `Forbidden`. The UI clears the current view and shows the owner-only refusal. |
| 404 | The requested resource does not exist. Use `NotFound`. |
| 409 | The operation conflicts with current state. Examples include `Conflict`, `StaleRevision`, `StalePtax`, and `OverrideBelowCost`. A stale revision or quote requires refreshing the corresponding tab. |
| 422 | Syntactically valid request with invalid input. Use `ValidationError`. |
| 429, 5xx | Rate limit or service failure. Use `RateLimited` or `Unavailable`. |

Errors use `{"error":{"code":"Conflict","message":"A operação conflita com o estado atual."}}`. The message is safe for operators and can be displayed as plain text. Keep cookies, credentials, sensitive request data, raw exceptions, and stack traces out of error envelopes. API routes return status codes with JSON error envelopes, including when authentication fails.

POST requests accept JSON objects only, with `Content-Type: application/json`, an `Idempotency-Key` UUID, and same-origin session cookies. The service checks the `Origin` before mutating, authorizes each write, and deduplicates by owner, operation, and idempotency key. Replaying an accepted request with the same key and payload returns the same acknowledgement without applying the write again. The bundle reuses the key for an unchanged submission within the open form and refreshes the corresponding tab after acknowledgement. IDs identify resources and are opaque, nonempty strings usable as path segments. Timestamps use RFC 3339 and dates use `YYYY-MM-DD`. Money uses integer minor units, with `USD` or `BRL` specified wherever the currency can vary.

## Visão Geral

`GET /overview` returns `data: null` while no fleet snapshot exists. A snapshot has the following fields.

| Field | Shape |
| --- | --- |
| `nodes` | `{online, total}`, both counts |
| `workloads` | `{running, total}`, both counts |
| `activeIncidents` | Count of open incidents |
| `finance` | `{currency, mrrMinor, opexMinor, marginPercent}`, with monthly recurring revenue, 30-day Opex and the current margin percentage |
| `health[]` | `{label, state, detail}`, with `state` one of `healthy`, `degraded`, `down` |
| `statusCard` | Optional shared json-render card spec with a catalogued type. Localize the card text for PT-BR. |

## Nós

| Method and path | Request and response |
| --- | --- |
| `GET /nodes` | Each item has `{id, name, role, status, telemetry}`. Status is `online`, `offline` or `draining`. Role is a display label. Telemetry has `{cpu, ram, disk, gpu}` with percentages from 0 to 100, or `null` for unavailable readings. |
| `POST /nodes/pair` | `{pairingLink}` submits the one-time opaque link issued for pairing. Return an acknowledgement. The link does not appear in reads or responses. |
| `POST /nodes/{id}/drain` | `{}` requests draining an online node. Return an acknowledgement. |

## Workloads

| Method and path | Request and response |
| --- | --- |
| `GET /workloads` | Each item has `{id, name, project, tenantId, tenantName, nodeId, nodeName, status, vcpu, ramGiB}`. Status is `running`, `starting`, `paused` or `failed`. The UI filters by node, status, and a text search. |
| `GET /workloads/{id}/logs` | Opens the stream below. An auth or other HTTP failure before the stream starts uses the normal error envelope. |
| `POST /workloads/{id}/restart` | `{}` requests a restart. Return an acknowledgement. |
| `POST /workloads/{id}/move` | `{targetNodeId}` moves the workload to an eligible node. The picker uses online nodes from `GET /nodes` and omits the workload's current node. The service verifies destination eligibility at write time. Return an acknowledgement. |

The successful log response uses `Content-Type: text/event-stream` and UTF-8. Send `event: log` with a JSON `data` object containing a string `line`. Terminate each event with a blank line. LF and CRLF are supported. Strip sensitive data at source and cap events at 16 KiB and lines at 4,096 characters. A replay may send up to 200 recent lines before following live output. The browser keeps the latest 200 lines and closes the connection on panel close or tab change. Send a comment heartbeat as needed and `event: end` with `data: {}` before a normal close. A user can reconnect after a dropped stream. Reconnects start a new replay.

```text
: heartbeat

event: log
data: {"line":"2026-01-01T00:00:00Z Serviço iniciado"}

event: end
data: {}

```

## Incidentes

`GET /incidents` returns items with `{id, title, description, source, severity, status, startedAt}`. Severity is `critical`, `warning` or `info`. Status is `open` or `resolved`. The drawer uses the incident from the response and the filter uses severity.

## Precificação

`GET /prices` returns `{revision, items}` within `data`. The revision is a string for the catalog version. Each matrix item has `{id, name, description, basis, prices}`. Basis is `assumed` or `confirmed`, rendered as **Assumido** or **Confirmado**. `prices` has a `USD` and a `BRL` entry, each with `{costMinor, monthlyMinor}`. The two currencies are quoted by the service and can be overridden independently.

`POST /prices/publish` receives `{revision, overrides, overrideBelowCost}`. Each override is `{skuId, currency, monthlyMinor}`. An empty override list publishes the current matrix. The service validates the revision and recomputes the below-cost check atomically when publishing. If any price in the matrix is below cost, the owner must explicitly confirm by setting `overrideBelowCost: true`. A required confirmation returns HTTP 409 with code `OverrideBelowCost` and leaves the matrix unpublished. Successful publication returns an acknowledgement and the next read returns the published matrix.

## Clientes

| Method and path | Request and response |
| --- | --- |
| `GET /customers` | Returns `{items, ptax}`. Each account has `{id, name, status, currency, balanceMinor}`. Status is `active`, `low`, or `suspended`. `ptax` is `{id, date, brlPerUsd}` for the current BCB PTAX quote, or `null` if unavailable. |
| `GET /customers/{id}/ledger` | Each item has `{id, description, amountMinor, balanceMinor, createdAt, ptaxDate}` in account currency. `amountMinor` is signed. `ptaxDate` is nullable. Return newest first. |
| `POST /customers/{id}/credits` | `{amountBrlMinor, ptaxId}` grants a positive amount using that BCB quote. The UI shows an estimate. The service validates freshness, rounds the authoritative conversion to the account's minor units, and records the grant and quote in the ledger atomically. Return an acknowledgement. |

## Convites

`GET /invites` returns items with `{id, name, creditBrlMinor, createAutomagik, status, expiresAt, link}`. Status is `pending`, `used`, `expired` or `revoked`. The service supplies an absolute HTTPS redemption URL without userinfo only for pending invites. The UI offers to copy the URL locally.

`POST /invites` takes `{name, creditBrlMinor, createAutomagik}` and returns an acknowledgement. The service creates a single-use invite, applies its nonnegative BRL credit at most once on redemption, and applies the Automagik option when requested.

## Configurações

`GET /settings` returns `{projectLimit, secretPresence}`. `projectLimit` is an integer per account or `null`. `secretPresence` maps `identity`, `workspaceKeys` and `billing` to booleans. Omit unknown indicators. Return presence flags only.

`POST /workspace-keys/rotate` takes `{}` and returns an acknowledgement. The service activates the replacement keys and invalidates the prior keys. Neither response contains key contents, prefixes, or fingerprints.
