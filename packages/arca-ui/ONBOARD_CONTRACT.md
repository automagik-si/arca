# Self-hosted onboarding contract

Build the offline bundle with `npm --prefix packages/arca-ui run build`. Run
`npm --prefix packages/arca-ui run build -- --check` to compare every output
with its source and verify the manifest. The Rust build embeds the committed
files without running Node.

```text
packages/arca-ui/dist/
  manifest.sha256
  shared/
    tokens.css
    arca-ds.css
    fonts/
      fredoka-latin.woff2
      dm-sans-latin.woff2
      OFL-Fredoka.txt
      OFL-DMSans.txt
    arca-ark/
      arca-ark-horizontal.svg
      favicon.svg
      favicon-32.png
      apple-touch-icon-180.png
      arca-ark-flight.js
      arca-ark-splash.js
    logos/
      triskle-three-colours.svg
  self-hosted/
    index.html
    app.js
    app.css
```

`manifest.sha256` lists every other file as a lowercase SHA-256 digest, two
spaces, and a path relative to `dist/`, sorted by path. Bundle references use
root-relative `/shared/…` and `/onboard/…` paths. The build preserves the
upstream token values and maps its font URLs to the bundled files.

## Loopback routes

| Method and path | File |
| --- | --- |
| `GET /onboard` | `self-hosted/index.html` |
| `GET /onboard/{path}` | `self-hosted/{path}` |
| `GET /shared/{path}` | `shared/{path}` |

The API is same-origin. Requests with bodies and JSON responses use
`Content-Type: application/json`.

### `GET /api/local/bootstrap`

`200 OK`

```json
{
  "nodeName": "my-node",
  "arcaVersion": "0.60.0",
  "onboardingComplete": false,
  "hasProjects": false,
  "incusReady": true,
  "idStatus": {
    "mode": "deferred",
    "connected": false,
    "providerUrl": "<provider-url>",
    "userName": null
  },
  "provider": {
    "configured": false,
    "kind": null,
    "label": null,
    "detectedAcp": [
      { "id": "claude-acp", "label": "Claude Code (ACP)", "available": false },
      { "id": "codex-acp", "label": "Codex (ACP)", "available": false }
    ]
  },
  "cluster": {
    "linked": false,
    "peerCount": 0,
    "peers": []
  }
}
```

`idStatus.mode` is `deferred` or `ready`. `providerUrl` is the Automagik ID
service URL supplied at runtime. In `ready` mode, the onboarding page offers
that service's recognition and creation flow, then reads `connected` and
`userName` from bootstrap. Each cluster peer has a string `name` and boolean
`connected` field. The UI displays Canvas shortcuts only when `hasProjects`
is true.

### `POST /api/local/provider`

Request fields

- `kind` is one of `claude-acp`, `codex-acp`, `deepseek-key` or `deepseek-account`.
- `apiKey` is an optional string used with `deepseek-key`.

`200 OK` returns `{ "ok": true, "configured": true, "kind": "…", "label": "…" }`.
`400` returns `{ "error": "…" }`.

### `POST /api/local/cluster/join`

Send `{ "link": "…" }` with the pairing link printed by `arca link pair`.

`200 OK` returns

```json
{
  "ok": true,
  "peerName": "peer",
  "peerCount": 1,
  "peers": [{ "name": "peer", "connected": true }]
}
```

`400` and `502` return `{ "error": "…" }`.

### `POST /api/local/cluster/pair`

Send `{ "minutes": 15 }` or omit `minutes`. `200 OK` returns
`{ "ok": true, "link": "…", "expiresInMinutes": 15 }`.

### `POST /api/local/doctor/chat`

Send `{ "message": "…" }` with an optional `history` array of preceding
turns. Each turn has a `role` of `user` or `assistant` and a string `content`.

`200 OK` returns
`{ "reply": "…", "provider": "…", "cards": [], "hasProjects": false }`.

Each item in `cards` is a JSON Render spec with a string `root` referencing
an entry in the `elements` object. Each element has `type` and `props`, and
may have a `children` array of element IDs. Cards accept these literal props.

| Card | Optional fields specific to the card |
| --- | --- |
| `InstallProgressCard` | `progress` (number from 0 to 100), `status` |
| `ApprovalCard` | `action`, `status` |
| `FamilyMenuCard` | `items` (array of strings) |
| `ProjectStatsCard` | `stats` (array of objects with string `label` and string or number `value`) |
| `ServiceActionCard` | `service`, `action`, `status` |
| `ChiefOfStaffProposalCard` | `proposal`, `status` |
| `ErrorRecoveryCard` | `error`, `recovery` |
| `OpenProductCard` | `product`, `label` |

All cards accept optional string `title`, `summary`, `description` and
`message` fields. Fields in the table are strings unless noted. Card action
fields describe actions as text. The onboarding controls use the loopback
routes listed above. Unknown types, unsupported fields, and malformed
elements become text summaries.
