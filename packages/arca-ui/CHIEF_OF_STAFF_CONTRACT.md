# Focused approvals and Doctor · Chief of Staff

Serve `dist/ap/index.html` at `GET /ap/{id}`, `dist/ap/app.{js,css}` at
`/ap/app.{js,css}`, and `dist/shared/*` at `/shared/*`. The sidebar is included in
`dist/admin` under the existing [Admin API contract](ADMIN_CONTRACT.md).
All API routes use same-origin session cookies and JSON. Serve HTML and API
responses with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
Apply the [Canvas document headers](CANVAS_CONTRACT.md#required-response-headers)
to the focused page. Serve audio permission for Admin with
`Permissions-Policy: microphone=(self)` where a permissions policy is set.

Protect each POST with a same-origin `Origin` check, require
`Content-Type: application/json` and a UUID `Idempotency-Key`. The browser
reuses the key for an unchanged retry in the mounted view. Scope deduplication
to the authenticated principal and operation. Replay the committed result for
the same key and body. Reject reuse with a different body. Bind each approval
or proposal ID to its owner and apply the intended operation at most once,
including requests with different keys. IDs use 1–128 ASCII letters, digits,
underscores or hyphens and begin with a letter or digit.

## Focused approval

| Method and path | Contract |
| --- | --- |
| `GET /ap/{id}` | Serve the HTML shell for the requested ID. The browser ignores query parameters. |
| `GET /v1/approvals/{id}` | Return the [canonical ApprovalCard](CANVAS_CONTRACT.md#get-v1approvalsid) directly, with no outer JSON envelope. For this surface, optionally provide a WhatsApp HTTPS URL in `returnTarget`. |
| `POST /ap/{id}/decide` | Accept `{"decision":"approve"}` or `{"decision":"decline"}`. Return the final canonical ApprovalCard directly. |

Use plain PT-BR for the title, summary, and before/after values. Limit each
display string to 4,000 characters. Both
`destructive: true` and `stepUpRequired: true` require an Automagik ID
confirmation for approval. Refusal stays available for an authorized user and
applies no requested change. The server checks biometric freshness again when
it receives an approval. If freshness has lapsed, respond with
`403 {"error":{"code":"StepUpRequired"}}` and reflect the new challenge in the
next canonical read. Use `401` with an optional `error.signInUrl` for sign-in.

Bind step-up to the account, approval, exact operation, expiry and the
server-registered return to `/ap/{id}`. Automagik ID verifies the passkey and
the server records the decision before returning the browser to the focused
page. The browser reads the receipt from the canonical endpoint.

After 240 seconds an unexpired pending card remains actionable. On a late
tap, the backend reclaims or re-asks the pending request through the approval
relay when necessary, retaining the same ID and a single active solicitation.
Recheck authorization, true expiry and decision state atomically with
recording the decision. The optional RFC 3339 `reaskedAt` indicates a re-ask.
Use these final responses:

| Status | Receipt |
| --- | --- |
| `200` with `approved`, `declined` or `expired` | Show the canonical result. |
| `409` | Include the final card when available. The UI otherwise reports an already-decided request. |
| `410` | Include the expired card when available. The UI reports expiry even when the response has no card. |

Pending cards show the actual `expiresAt` deadline. A terminal card or an
elapsed deadline removes the decision controls and offers **Voltar ao
WhatsApp** when the card has a valid `returnTarget`.

### Allowed navigation

The browser accepts an absolute URL starting with the literal
`https://id.automagik.si/` for sign-in and step-up, or `https://wa.me/` for the
WhatsApp return. The parsed origin must match exactly. Userinfo, explicit
ports, alternate schemes, relative URLs, whitespace, control characters and
backslashes are rejected. The UI exposes only user-triggered links and sends
no referrer. The provider and the application must bind the identity
continuation to a registered application route. Supply a WhatsApp destination
from the authorized conversation on the server.

## Chief of Staff API

Paths below are relative to `/admin/api/chief-of-staff`. Every operation checks
the Admin owner session. Success uses `{"data":…}` and errors use
`{"error":{"code":"…","message":"…"}}`. Use `401 Unauthenticated` for expired
sessions and `403 Forbidden` for denied owner access.

| Method and path | Request and success payload |
| --- | --- |
| `POST /chat` | Send `{threadId?, message?, audio?}` with text or audio. Return `data: {threadId, message, proposal?}`. Omit `threadId` on the first turn. Use at most 4,000 characters for each message. Audio is `{mimeType, data}` with the recorded `audio/*` type and standard base64 for at most 2,000,000 decoded bytes and 30 seconds. The receiving service validates and transcribes it. |
| `GET /proposals/{id}` | Return `data: {threadId, proposal}` with the server's current state for that ID. This read is authorized independently and has no execution effect. |
| `POST /execute` | Send `{proposalId}` with `overrideBelowCost: true` only for explicit below-cost confirmation. Return `data: {accepted: true}` with `200` or `202` once execution is durably recorded. |

Chat can return `read_only` or `signature_required` proposals. Issue a
proposal-specific ID challenge for any write, with a server-controlled return
to `/admin?chiefProposal={id}`. The initial proposal carries the validated
`stepUpUrl`. The challenge binds the owner, proposal ID, immutable action
arguments, expiration and any below-cost override. Generate the signature
prompt and the mutation details shown in the card from the stored arguments.
Store the verified signature server-side. The continuation carries the
proposal ID alone.

On return the browser reads the canonical proposal. A verified `signed`
state enables a separate, explicit execution button. A pending signature can
still be completed from the returned card, and the `executed` and `expired`
states render receipts. The execution endpoint must verify and consume the
matching operator signature atomically with accepting the write. It rejects
missing or invalid signatures with `403 StepUpRequired`, expired proposals
with `410`, and conflicting state with `409`. The endpoint loads the signed
arguments by ID and rechecks prerequisites such as an eligible workload
destination, current price revision and current PTAX quote.

### ChiefOfStaffProposalCard catalog

A proposal contains `id`, `kind`, `state` and `spec`. Mutating proposals
also require an RFC 3339 `expiresAt`. Provide `stepUpUrl` for
`signature_required` and omit it or use `null` in other states.

| `kind` | What the card describes |
| --- | --- |
| `incident_diagnostics` | Read-only observations, impact and recommended follow-up. |
| `instance_move` | Workload, source, destination and expected impact. |
| `pricing_margin` | Simulated margin, price changes and below-cost exposure. A simulation uses `read_only`. A proposal to publish the simulated prices requires a signature. |
| `ptax_credit_grant` | Account, BRL amount, PTAX quote and date, and estimated credit. |

Pricing proposals carry a boolean `overrideBelowCost`. When true, the card
shows **OverrideBelowCost** and publication requires a checked confirmation
after signing. If the execution check discovers a new below-cost price, send
`409 OverrideBelowCost`. The operator requests a new proposal and signs the
updated terms.

```json
{
  "id": "proposta-demo",
  "kind": "instance_move",
  "state": "signature_required",
  "expiresAt": "2026-12-03T15:10:00Z",
  "stepUpUrl": "https://id.automagik.si/confirm/proposta-demo",
  "spec": {
    "root": "proposta",
    "elements": {
      "proposta": {
        "type": "ChiefOfStaffProposalCard",
        "props": {
          "title": "Mover workload",
          "summary": "Mova o serviço de testes para o nó com capacidade disponível.",
          "proposal": "Origem: nó A\nDestino: nó B\nImpacto: até 30 segundos de indisponibilidade."
        }
      }
    }
  }
}
```

The spec has exactly one catalogued root, with `children` absent or empty.
`title` and `summary` are required and nonblank. Optional display fields are
`description`, `message`, `proposal` and `status`. Each value is a plain
string of at most 4,000 characters. Unsupported types, extra elements, props
such as URLs or event handlers, and malformed cards produce an inert error.
All text is rendered as text nodes. Execution controls come from the trusted
proposal state and local code outside the rendering catalog.
