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

The API requires a loopback Host and checks the Origin of browser POST
requests against that Host. The Unix listener also requires a direct
local peer. Requests with bodies and JSON responses use
`Content-Type: application/json`.

The PT-BR wizard goes from the skippable Arca Ark splash through arrival,
provider selection and a short launch into Doctor chat. Reduced motion
opens only the interactive screens. A node with a configured provider
opens chat directly. The provider pill reopens provider selection and
preserves the conversation. Pairing is available through the cluster API.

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

The local node owns the identity state. Recognizing a name in this wizard
only changes the next step in Doctor setup. It grants no service access,
fleet enrollment, capacity sharing or approval rights.

- `mode: "deferred"` keeps local setup available. The node currently returns
  this mode. The other states below are exercised with browser fixtures.
- With `mode: "ready"` and `connected: false`, the node can advertise
  `startPath: "/api/local/identity/start"`. Only a click starts a relative
  POST with JSON `{}`. The UI expects `{ "authorizeUrl": "…" }` on the
  Automagik ID origin and navigates in the same tab. This is an optional
  interface for the identity adapter. The node does not implement it yet.
  Without `startPath`, a valid `providerUrl` opens in a separate tab.
  Both destinations must be on `https://id.automagik.si`.
- After a return, focus change or manual refresh, bootstrap remains authoritative.
  Only `mode: "ready"` with `connected: true` shows the recognized account.
  `userName` is optional. Only an explicit `offline: true` on that account
  shows offline recognition. A missing identity or failed read clears the name.

Each cluster peer has a string
`name` and boolean `connected` field. The chat offers the project prompt only
when `hasProjects` is true.

### `POST /api/local/provider`

Request fields

- `kind` is one of `claude-acp`, `codex-acp` or `deepseek-key`.
- `apiKey` is required for `deepseek-key`. The server trims it, checks it
  through DeepSeek's authenticated models endpoint and saves it atomically
  in `local-provider.json` with mode `0600`. Responses omit the key.

For Claude Code or Codex, the server checks that the corresponding binary
is executable on the Arca process's PATH. The wizard disables choices
reported as unavailable by bootstrap.

`200 OK` returns `{ "ok": true, "configured": true, "kind": "…", "label": "…" }`.
Errors use `{ "error": "…" }` with `400` for invalid input or unavailable
executables, `401` for a rejected key and `502` for an upstream failure.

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
The message and each turn are limited to 4,000 UTF-8 bytes. The server accepts
at most 100 turns and sends the most recent 12 to the provider.

`200 OK` returns
`{ "reply": "…", "provider": "…", "cards": [], "hasProjects": false }`,
where `provider` is the display label. The Doctor has four read-only
inspections.

| Tool | Data |
| --- | --- |
| `node_status` | Node name, Arca version, Incus reachability, project and peer counts, and instance counts by status |
| `list_projects_and_instances` | Incus project names and instance names, projects, types, statuses, and IPv4 addresses |
| `list_services` | Managed services with Incus status, edge status and route counts by reach, or containers in the Incus `arca` project if desired state is unavailable |
| `node_metrics` | CPU count and load averages, host memory, root filesystem capacity and host uptime |

With DeepSeek, the server calls Chat Completions and returns tool results to
the model for up to four tool rounds. Claude Code and Codex receive the
inspection results as prompt context in a bounded subprocess with closed
stdin. The selected provider receives the conversation and the node facts
used to produce the answer.

Errors use `{ "error": "…" }`. Invalid input or missing provider
configuration returns `400`. Rejected DeepSeek credentials return `401`.
A failed or timed-out model call returns `502` and chat shows the error
while keeping the message available to retry.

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
