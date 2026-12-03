# Canvas and Unified Approvals contract

Serve `dist/canvas/index.html` at `GET /canvas`. The
document loads `/canvas/app.js`, `/canvas/app.css`, and the existing `/shared/*`
assets from the serving origin. These are integration routes for callers of
the bundle. The build emits the assets and the sorted SHA-256 manifest with
`node scripts/build.mjs` from this package. The current local Rust router
serves onboarding. See the [focused approval contract](CHIEF_OF_STAFF_CONTRACT.md#focused-approval)
for the standalone `/ap/{id}` bundle.

Use the same authenticated origin for JSON and SSE. JSON requests with bodies
and JSON responses use `Content-Type: application/json`. Bind every read,
event, decision, and return handoff to the authenticated account and the
requested project or approval. Use opaque case-sensitive IDs of 1–128 ASCII
letters, digits, underscores, or hyphens, starting with a letter or digit.
Send display copy in plain PT-BR text. Dates use RFC 3339 timestamps.

## `GET /v1/canvas/aggregate`

`200 OK` returns a full snapshot.

```json
{
  "hasProjects": true,
  "projects": [
    {
      "id": "projeto-demo",
      "kind": "cloud",
      "name": "Projeto demo",
      "health": { "status": "healthy", "summary": "Os serviços estão funcionando normalmente." },
      "metrics": [
        { "label": "Uso de memória", "value": "2 de 8 GB em uso" },
        { "label": "Espaço disponível", "value": "42 GB livres" }
      ],
      "services": [
        { "name": "Site de demonstração", "status": "running", "detail": "Disponível para visitas." }
      ],
      "recentActions": [
        { "summary": "Site atualizado", "occurredAt": "2026-01-01T14:00:00Z" }
      ]
    },
    {
      "id": "node-home",
      "kind": "self-hosted",
      "name": "Nó de demonstração",
      "health": { "status": "attention", "summary": "O espaço livre está acabando." },
      "metrics": [{ "label": "Espaço disponível", "value": "4 GB livres" }],
      "services": [],
      "recentActions": []
    }
  ],
  "pendingApprovalCount": 1,
  "approvalIds": ["solicitacao-demo"]
}
```

- `hasProjects` is authoritative. With `false`, send `projects: []`. The
  switcher and all Canvas controls stay hidden. Account approvals can still be
  present.
- `projects` contains authorized Cloud projects and linked self-hosted nodes in
  display order. The pair `kind` and `id` identifies a switcher entry.
  `health.status` is `healthy`, `attention`, or `offline`.
- `metrics` contains up to 20 human-readable labels and string or numeric
  values per project. Include units where relevant. `services` lists services
  with status `running`, `starting`, `stopped`, or `unavailable` and optional
  detail. Send `recentActions` newest first.
- `pendingApprovalCount` is a non-negative integer. `approvalIds` lists the
  current account's pending approvals in display order. The client fetches each
  card from the approval endpoint.

## `GET /v1/approvals/{id}`

`200 OK` returns the canonical `ApprovalCard`.

```json
{
  "id": "solicitacao-demo",
  "kind": "Aumentar espaço do projeto",
  "summary": "Dar mais espaço ao site de demonstração.",
  "changes": [{ "label": "Espaço de armazenamento", "before": "10 GB", "after": "20 GB" }],
  "destructive": false,
  "stepUpRequired": false,
  "stepUpUrl": null,
  "expiresAt": "2026-01-01T14:10:00Z",
  "status": "pending",
  "reaskedAt": "2026-01-01T14:04:00Z",
  "returnTarget": "/ap/solicitacao-demo/return"
}
```

- `kind` is the display title and `summary` describes the requested change.
  Keep rendered text fields within 4,000 characters. Each diff row names a
  field and gives literal before and after values. Use `null` for an absent
  value.
- `status` is `pending`, `approved`, `declined`, or `expired`. The server
  owns expiry and decision state. An expired read can also return `410 Gone`
  with the card when details remain available. Use `404` for unknown or
  unavailable IDs.
- Both `destructive` and `stepUpRequired` require explicit passkey confirmation
  before approval. Provide an absolute `stepUpUrl` on the exact HTTPS origin
  `https://id.automagik.si` for a pending card that requires it, and `null`
  otherwise. The identity provider owns the passkey ceremony. Bind the
  challenge to the account, approval, operation, expiry, and a server-registered
  continuation back to the appropriate approval view. After passkey verification the server
  records the authorized decision and sends the user back to that view to
  read the receipt.
- A re-ask reuses the same approval ID while the card remains pending and
  unexpired. After 240 seconds the server may set optional `reaskedAt` to the
  time it re-asked and emit an `approval` event. That threshold affects
  notification only. Both views keep the card actionable until the server
  decides it or `expiresAt` passes. A request for an already expired change
  requires a new approval ID.

## `POST /v1/approvals/{id}/decide`

Send `{ "decision": "approve" }` or `{ "decision": "decline" }`.
Routine approvals and refusals can use this endpoint directly. Recheck
authorization, pending status, expiration, and the approval's step-up
requirements atomically before writing. Protect the endpoint against CSRF
with a same-origin `Origin` check and require JSON with the authenticated
session. Keep concurrent submissions from applying a change twice.

| Response | Body and client behavior |
| --- | --- |
| `200 OK` | The canonical card with a final status. Show a receipt. |
| `409 Conflict` | The canonical final card if available. Show that result or a generic already-decided receipt. |
| `410 Gone` | The expired card if available. Show an expired receipt. |
| Other error | Show a retryable decision error. |

## `GET /v1/canvas/events`

Use `Content-Type: text/event-stream` and UTF-8. Flush the initial headers and
send comment heartbeats as needed. Events carry a single JSON value.

| Event | Example data | Client behavior |
| --- | --- | --- |
| `aggregate` | `{}` | Re-fetch projects, service states, activity, and the approval count. |
| `active-project` | `{"kind":"self-hosted","id":"node-home"}` | Select the linked entry in the same switcher used for local changes. Selecting an entry in the browser is local to that tab. |
| `approval` | `{"id":"solicitacao-demo"}` | Re-fetch the displayed card and refresh the aggregate for the pending count and list. |

`GET /v1/canvas/events?approvalId={id}` is the scoped stream for the Canvas
approval view. Send only approval events for that authorized ID there. On
initial connection or reconnection the client re-reads the relevant JSON
snapshots. The stream carries IDs and invalidation signals so a reconnect can
always recover from missed events by reading the canonical endpoints.

## Canvas approval return handoff

The Canvas bundle also supports its original dedicated approval view for
existing hosts. It ignores query parameters for navigation. In that view,
the optional `returnTarget` field
exposes **Voltar ao WhatsApp** when it matches `/ap/{id}/return` exactly or the
absolute HTTPS equivalent on the serving origin. The server-side return handoff
handler must authorize that route and resolve it to an approved WhatsApp HTTPS
destination from a server-side allowlist. Destinations supplied by a client,
other origins, credentials, query strings, and fragments are excluded from
the bundle's return link.

## Required response headers

```http
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'
X-Content-Type-Options: nosniff
Cache-Control: no-store
Referrer-Policy: no-referrer
```

Serve the framing policy as a response header on HTML routes. Use
`nosniff` and correct media types on assets, and `no-store` on the bundle
entry documents, JSON, SSE, and return handoff. Fonts, artwork, and scripts
load locally. The only identity navigation is the user's explicit selection
of the validated passkey link.
