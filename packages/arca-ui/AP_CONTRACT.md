# Focused approvals

Serve `dist/ap/index.html` at `GET /ap/{id}`, `dist/ap/app.{js,css}` at
`/ap/app.{js,css}`, and `dist/shared/*` at `/shared/*`.
All API routes use same-origin session cookies and JSON. Serve HTML and API
responses with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
Apply the [Canvas document headers](CANVAS_CONTRACT.md#required-response-headers)
to the focused page.

Protect each POST with a same-origin `Origin` check, require
`Content-Type: application/json` and a UUID `Idempotency-Key`. The browser
reuses the key for an unchanged retry in the mounted view. Scope deduplication
to the authenticated principal and operation. Replay the committed result for
the same key and body. Reject reuse with a different body. Bind each
approval ID to its owner and apply the intended operation at most once,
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
