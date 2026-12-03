# Admin API

Serve `dist/admin/index.html` at `/admin` and `/admin/`, the admin scripts and styles at `/admin/app.js` and `/admin/app.css`, and `dist/shared/*` at `/shared/*`. Serve all API routes below on the same HTTPS origin under `/admin/api`. The bundle is static. It uses the browser's cookie session and makes no background requests to the identity provider or a CDN.

## Session, errors, and writes

The UI calls `GET /session` first. An authenticated owner receives `{"data":{"role":"owner"}}`. Every API endpoint, including the log stream, independently verifies the session and owner role, except `POST /signout`, which requires only an authenticated session. All API responses use `Cache-Control: no-store`.

| HTTP | Meaning |
| --- | --- |
| 200 | Successful JSON read or write. JSON responses use `Content-Type: application/json` and the envelope `{"data":…}`. Lists expose `data.items` and return an empty array when there are no records. |
| 202 | A write was accepted asynchronously. The response uses the same JSON envelope. For writes, return an acknowledgement such as `{"data":{"accepted":true}}`. |
| 401 | Missing or expired session. Use `Unauthenticated` and optionally include `error.signInUrl` pointing to an HTTPS entry point on `id.automagik.si`. The user follows that link to start sign-in. The service handles session creation and the return to `/admin`. |
| 403 | Authenticated non-owner. Use `Forbidden`. The UI clears the current view and shows the owner-only refusal with **Sair**. |
| 404 | The requested resource does not exist. Use `NotFound`. |
| 409 | The operation conflicts with current state. Examples include `Conflict`, `StaleRevision`, `StalePtax`, and `OverrideBelowCost`. A stale revision or quote requires refreshing the corresponding tab. |
| 422 | Syntactically valid request with invalid input. Use `ValidationError`. |
| 429, 5xx | Rate limit or service failure. Use `RateLimited` or `Unavailable`. |

Errors use `{"error":{"code":"Conflict","message":"A operação conflita com o estado atual."}}`. The message is safe for operators and can be displayed as plain text. Keep cookies, credentials, sensitive request data, raw exceptions, and stack traces out of error envelopes. API routes return status codes with JSON error envelopes, including when authentication fails.

POST requests accept JSON objects only, with `Content-Type: application/json`, an `Idempotency-Key` UUID, and same-origin session cookies. The service checks the `Origin` before mutating, authorizes each write, and deduplicates by owner, operation, and idempotency key. Replaying an accepted request with the same key and payload returns the same acknowledgement without applying the write again. The bundle reuses the key for an unchanged submission within the open form and refreshes the corresponding tab after acknowledgement. IDs identify resources and are opaque, nonempty strings usable as path segments. Timestamps use RFC 3339 and dates use `YYYY-MM-DD`. Money uses integer minor units, with `USD` or `BRL` specified wherever the currency can vary.

`POST /signout` takes `{}` and ends the current cookie session. Return an acknowledgement and expire the session cookie for both owner and non-owner sessions. The handler must check the origin and session without requiring the owner role. The UI clears the workspace after acknowledgement or a 401 and uses the sign-in URL from the response or from a fresh 401 on `GET /session`.

### Owner approvals

For operations that require a passkey, the initial response includes `{approvalId, publicKey, statement, says}`. The browser presents a confirmation and requests a WebAuthn assertion using `publicKey`, the JSON form of `PublicKeyCredentialRequestOptions`. It sends `{assertion}` to `POST /approvals/{approvalId}` and refreshes only when the operation completes. For secret changes it uses fixed confirmation text and generic errors. The service keeps secret values out of approval data.

A long-running call may return HTTP 202 with `{state: "working", poll}`. The UI reads the same-origin `GET /operations/{id}` or `GET /approvals/{id}` path named in `poll` until the terminal response. Return `{state: "done", …}` on completion, `{state: "failed", …}` on failure, or `{refused: "capacity"}` when a project cannot be placed. An operation that already completed may return `state: "done"` directly. An operation with no passkey step may return the standard acknowledgement.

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
| `GET /customers` | Returns `{items, ptax}`. Each account has `{id, name, status, currency, balanceMinor}`. Status is `pending`, `active`, `low`, `suspended`, or `closed`. `ptax` is `{id, date, brlPerUsd}` for the current BCB PTAX quote, or `null` if unavailable. |
| `GET /customers/{id}` | Returns account details including `projects: [{id, name, state, size}]` and optional `closeBlock` as a plain-text reason the account cannot be closed. A project can be `ready`, `waiting_room`, or `declined`. Older responses may include the project array on the customer list item. |
| `GET /requests` | Returns `{requests}` (also accepts `{items}`). A signup has `{kind: "person", customerId, displayName, requestedAt}`. A size request has `{kind: "size", projectId, name, customerId, displayName, size}`. The size has `{name, title, vcpu, memoryGb, diskGb}`. The UI skips unfamiliar request kinds. |
| `GET /removals` | Returns `{removals}` (also accepts `{items}`). Each item has `{id, customerId, displayName, project: {id, name}, service, parts, byOwner}`. A null `service` identifies a whole-project removal. Each part can include `name` and `title`. |
| `POST /customers/{id}/approve` | `{}` approves a pending signup. |
| `POST /projects/{id}/approve-size` | `{}` approves a pending size request. |
| `POST /projects/{id}/decline-size` | `{}` declines a pending size request. Return an acknowledgement or `{state: "declined"}`. |
| `POST /removals/{id}/approve` | `{}` approves the selected removal request. |
| `POST /removals/{id}/decline` | `{}` declines the selected removal request. Return an acknowledgement or `{state: "declined"}`. |
| `POST /projects/{id}/remove` | `{idempotencyKey}` requests direct removal of the project and its resources. The body key matches the header. The UI requires explicit confirmation before sending. |
| `POST /customers/{id}/close` | `{}` closes the account if eligible. The UI requires explicit confirmation before sending. The service revalidates the account and any balance write-off when applying the action. |
| `GET /customers/{id}/ledger` | Each item has `{id, description, amountMinor, balanceMinor, createdAt, ptaxDate}` in account currency. `amountMinor` is signed. `ptaxDate` is nullable. Return newest first. |
| `POST /customers/{id}/credits` | `{amountBrlMinor, ptaxId}` grants a positive amount using that BCB quote. The UI shows an estimate. The service validates freshness, rounds the authoritative conversion to the account's minor units, and records the grant and quote in the ledger atomically. Return an acknowledgement. |

The UI reads both queues when the owner opens **Solicitações pendentes** or a customer detail panel. For each queue, a 404 or empty response may stand for an unavailable or empty queue. The account panel filters requests by customer ID. Pending accounts in `GET /customers` can also populate the signup queue.

## Convites

`GET /invites` returns items with `{id, name, creditBrlMinor, createAutomagik, status, expiresAt, link}`. Status is `pending`, `used`, `expired` or `revoked`. The service supplies an absolute HTTPS redemption URL without userinfo only for pending invites. The UI offers to copy the URL locally.

`POST /invites` takes `{name, creditBrlMinor, createAutomagik}` and returns an acknowledgement. The service creates a single-use invite, applies its nonnegative BRL credit at most once on redemption, and applies the Automagik option when requested.

`POST /invites/{id}/revoke` takes `{}`. Revocation disables redemption of a pending invite. The UI requires confirmation, then refreshes the invite list after acknowledgement.

## Configurações

`GET /settings` returns `{projectLimit, secretPresence}`. `projectLimit` is an integer per account or `null`. `secretPresence` maps `identity`, `workspaceKeys` and `billing` to booleans. Omit unknown indicators. Return presence flags only.

`POST /settings` takes `{projectLimit}`, a positive integer or `null` to remove the limit. The service validates the limit and returns an acknowledgement or an owner approval.

`GET /secrets` returns `{secrets}` (also accepts `{items}`). Each slot has `{name, title, set, onNode, needed, pendingRestart}`. The last four fields are booleans. `set` and `onNode` indicate whether a value is configured, `needed` signals that configuration is required, and `pendingRestart` signals that the tunnel restart is available. The optional boolean `restartUnclear` indicates that a requested restart has not been confirmed. The UI reads this endpoint when the owner opens **Gerenciar segredos da nuvem**. A 404 leaves the `secretPresence` indicators available.

`POST /secrets/{name}` takes `{value, idempotencyKey}` and sets or replaces a secret. The body key matches the header. Send the secret value only in this request body. Return an acknowledgement or an approval. Exclude secret values from responses, errors, statements, and logs.

`POST /secrets/{name}/restart` takes `{}` and applies the saved secret by restarting the tunnel. The UI asks for confirmation and surfaces the refreshed status.

`POST /workspace-keys/rotate` takes `{}` and returns an acknowledgement. The service activates the replacement keys and invalidates the prior keys. Neither response contains key contents, prefixes, or fingerprints.
