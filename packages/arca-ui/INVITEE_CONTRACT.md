# Stage 2 invitee API

Serve the bundle at `/invitee/?code=<code>` with shared assets under `/shared/`. The
trailing slash keeps the app’s relative asset paths valid. Invite codes, challenge IDs,
turn IDs, template IDs, project IDs and deployment IDs use 1–128 ASCII letters, digits,
underscores or hyphens. Treat codes and IDs as opaque.

The bundle uses same-origin requests and an HttpOnly, Secure session cookie. JSON
requests send `Accept: application/json`, and POST bodies use `Content-Type: application/json`.
Return JSON for successful calls, including acknowledgements. Error bodies can be
`{"error":"<stable-code>"}`. The UI maps HTTP statuses to localized messages. API calls
must return explicit errors in place of redirects. Check the request origin on writes,
bind the session to the invite, and authorize access to each turn, project and deployment
on the server. Derive credit balances, product availability and destinations there.

## Invitation and identity

- `GET /v1/invites/{code}` returns
  `{"status":"valid","inviterName":"Ana","inviteeName":"Ana","creditSummary":"10 créditos para começar"}`.
  The two display names are up to 160 characters and the localized credit summary is
  up to 240. Use 404 for an invalid code, 410 for an expired code and 409 when already
  claimed by another session. Return the valid response to the session that claimed the
  invite so it can resume the journey.
- `GET /v1/welcome?code={code}` returns `{"authenticated":true}` when the Automagik ID
  session is recognized and entitled to the invite. It may include `notified` (an
  array of product slugs) and `deployment` (the latest saved
  `{"projectId":"workspace-1","deployId":"deploy-1"}`, including terminal deployments).
  Otherwise it returns `{"authenticated":false,"signInUrl":"https://id.automagik.si/sign-in"}`.
  Return the invitation errors above when access to the invite fails.
- The inline identity card uses that URL for a user-initiated, top-level passkey
  handoff. The browser accepts only an absolute HTTPS URL whose origin is exactly
  `https://id.automagik.si`, with no username or password. Automagik ID recognizes or
  enrolls the single passkey on its own origin. The broker must issue an invite-bound
  operation with anti-CSRF state, check the return origin and path against registered
  values, and establish the Arca cookie through a server-side callback before
  returning to `/invitee/?code={code}&identity=return`. The bundle then checks
  `/v1/welcome` again. No passkey or password is created on the invitee origin.
- `POST /v1/welcome/whatsapp/start` accepts `{inviteCode, phone}` where `phone` is in
  E.164 format. The Automagik ID broker sends the OTP and returns `{challengeId}`.
  `POST /v1/welcome/whatsapp/verify` accepts `{inviteCode, challengeId, code}` where
  `code` is a six-digit string. Success returns `{"verified":true}` and establishes the
  same cookie, then the UI verifies the session through `/v1/welcome`. Use 422 for an
  incorrect OTP, 410 for an expired challenge and 429 for rate limits. Bind
  challenges to the invite and authentication transaction, expire and invalidate
  them, and rate-limit sends and guesses. Keep the phone and OTP out of URLs and logs.

## Doctor

- `POST /v1/doctor/message` accepts `{inviteCode, turnId}` to open the conversation. Later
  turns carry `message` (up to 4,000 characters), `audio`, or both. The UI records
  at most 30 seconds with permission and sends it only after the invitee presses
  **Enviar**. Audio is `{mimeType, data}` with the browser recorder's MIME type and
  Base64 bytes (max 512 KiB decoded). The server validates the bytes and handles
  transcription. The response is `{turnId}`.
- The UI mints a fresh `turnId` (`turn-` and a random UUID, or 32 hex digits where
  the browser lacks `randomUUID`) for each turn. **Tentar novamente** resends the
  opening turn with the same `turnId`, so the Doctor treats it as the same turn and
  the UI replaces what the interrupted attempt had drawn.
- `GET /v1/doctor/stream?turn={turnId}&inviteCode={inviteCode}` emits `text` with `{"text":"..."}` incremental
  chunks (max 32,000 characters per reply), `card` with a json-render spec (max 32 per reply), and
  `done` with `{}`. A terminal `error` stops the turn. The initial turn offers
  the family card. Keep safe user-facing copy in Brazilian Portuguese.
- Cards use the [json-render](https://json-render.dev/) shape `{root, elements}`
  with one root card and no children. The shared renderer accepts optional text
  fields `title`, `summary`, `description` and `message` besides the fields below.
  Send plain text. The bundle supplies the localized default titles.

| Card type | Props | Interaction |
| --- | --- | --- |
| `FamilyMenuCard` | `items: ["Automagik","Omni","Mykes","Lembr"]` | Automagik installs. The other listed products are marked **Em breve** and can be subscribed to. |
| `InstallProgressCard` | `progress` (0–100), `status` (text) | Deployment events drive the stage checklist. |
| `ErrorRecoveryCard` | `error`, `recovery` (text) | The deployment endpoint authorizes the retry and confirms a zero charge. |
| `OpenProductCard` | `product`, `label` (text) | Only a verified deployment's `ready` event supplies a workspace destination. |

- `POST /v1/family/{product}/notify` accepts `{inviteCode}` and returns
  `{"subscribed":true}`. Slugs are `omni`, `mykes` and `lembr`. Treat repeated opt-ins
  as idempotent for the session's account and product.

## Installation and handoff

1. `GET /v1/templates` returns `{"templates":[{"id":"automagik","product":"automagik"}]}`.
   Include one installable Automagik template per invitee.
2. `POST /v1/projects` accepts `{inviteCode, templateId}` and returns
   `{"id":"workspace-1"}`. Requests with a lost response can be sent again with
   the same `Idempotency-Key`. Also reuse the invitee's existing project for the
   same invitation and product across sessions or concurrent tabs.
3. `POST /v1/projects/{id}/deploys` accepts `{}` for the first attempt or
   `{"retryOf":"deploy-1"}` after a confirmed failure, and returns
   `{"id":"deploy-2"}`. Accept `Idempotency-Key` and return the same deployment for
   repetitions, including repeats of a lost response. Deduplicate concurrent
   attempts for the same project and predecessor. A retry starts on the same
   project and the service can resume work already saved. Never charge a failed
   attempt, including attempts from another tab or a retried request.
4. `GET /v1/projects/{id}/deploys/{deploy}/stream` begins with the current snapshot
   and then emits updates. Reconnecting to the same URL must replay the current
   state, including the terminal state if the deploy ended. The event types are:

   - `progress` carries `{stage, card}` where `stage` is an integer from 1–4.
     In order, the stages prepare the space, install Automagik, connect the
     account, and run the final check. The card is an `InstallProgressCard`.
   - Terminal `failed` carries `{chargedCredits: 0, card}` with an `ErrorRecoveryCard`,
     after billing confirms the attempt cost zero. An interrupted connection
     keeps the same deployment ID and can be reconnected without restarting.
   - Terminal `ready` carries `{url, card}` with an `OpenProductCard` and the
     authorized workspace URL (for example, `https://workspace-1.example.com/`).
     The backend must verify the destination belongs to the deployment and provide
     an account-aware handoff. The client requires an absolute HTTPS URL with no
     embedded credentials and opens it in a new tab from an explicit click.
     Keep identity credentials and invite codes out of the workspace URL.

Example progress event:

```text
event: progress
data: {"stage":2,"card":{"root":"card","elements":{"card":{"type":"InstallProgressCard","props":{"progress":45,"status":"Passo 2 de 4"}}}}}

```

SSE responds with `Content-Type: text/event-stream; charset=utf-8`. End events
with a blank line, flush updates immediately and disable proxy buffering. Use
comment heartbeats at intervals below 45 seconds. The client limits each line
to 16,384 UTF-16 code units, each assembled data event to 65,536, and each stream
to 4 MiB of input. It closes on terminal events, over-limit input, a 45-second
transport idle timeout or page exit.

## Serving headers

Set these headers on the document, with correct MIME types and `nosniff` on
the assets and `Cache-Control: no-store` on invite/session/Doctor/deploy data:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'
X-Content-Type-Options: nosniff
Cache-Control: no-store
Referrer-Policy: no-referrer
Permissions-Policy: microphone=(self)
```

Serve the document and API over HTTPS. Fonts, styles, icons and the Ark
animation load from the same origin. Only the invitee’s explicit passkey and
workspace clicks navigate to another origin.
