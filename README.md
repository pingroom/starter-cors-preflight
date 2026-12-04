# CORS preflight with PingRoom

When a retained browser request fails a preflight check, ask the deployment owner which documented response profile was active. PingRoom records their choice; local code checks that profile against the retained request and exports an attributed, per-rule audit.

This template evaluates a bounded subset of the [Fetch preflight algorithm](https://fetch.spec.whatwg.org/#cors-preflight-fetch) and [CORS check](https://fetch.spec.whatwg.org/#cors-check). It sends no HTTP request to the application, changes no server configuration and does not prove browser access, authentication or authorization.

## Try it offline

Choose **Use this template**, clone your copy, and use Node.js 22 or newer:

```sh
npm ci
npm test
npm run demo
```

The demo checks an explicit-origin profile, a credential-incompatible wildcard profile, a redirect response and Unknown. Tests and demos use `@pingroom/sdk` **0.9.0** with local mock transports, without credentials or live pings. Installation needs npm access; subsequent verification runs offline. GitHub Actions tests Node 22 and 24. `.npmrc` requests a 14-day dependency minimum age where npm supports it.

## Supply retained evidence

```sh
cp examples/cors.json cors.json
cp config.example.json config.json
npm run preview
```

Replace the fictional fixture with an immutable browser capture and 1–3 documented deployed response profiles. References identify evidence you already have; this starter does not fetch or authenticate those records. Confirm the profile reflects the same route, revision and request conditions.

| Input | Meaning |
| --- | --- |
| `auditId`, `title`, `context` | Revision ID (40 characters), title (40 UTF-16 units) and context (80 units). |
| `request.reference` | Browser evidence reference, up to 120 units. |
| `request.origin` | Already serialized HTTP(S) origin, up to 512 ASCII bytes, or literal `"null"` for an opaque origin. No trailing slash, default port or noncanonical host casing. |
| `request.method` | Exact retained method token, up to 64 bytes. Supply the browser-normalized method; custom method casing is preserved. |
| `request.credentials` | `omit`, `same-origin` or `include`. |
| `request.useCorsPreflight` | Retained Fetch flag as a boolean. Do not infer it merely because a preflight occurred. |
| `request.unsafeHeaderNames` | Complete browser-derived CORS-unsafe request-header names, 0–32 entries. Include Authorization when present. Do not copy arbitrary raw header values or infer safelisting here. |
| `profiles` | 1–3 records with `id`, `label`, `reference`, `status` and `headers`. |
| `status` | Retained integer HTTP response status, 100–599. |
| `headers` | Up to 32 `{name,value}` fields, preserving duplicate fields and their order. Names are ASCII tokens; values are normalized ASCII, at most 1,024 bytes each, without surrounding spaces/tabs or control characters other than interior tabs. An absent field differs from a field with `value: ""`. |

Profile IDs allow up to 12 characters, labels 24 UTF-16 units and references 40. IDs begin with a lowercase letter and contain lowercase letters, digits, `_` or `-`; Unknown and prototype-related IDs are reserved. Labels and IDs must be distinct. Header names are folded to lowercase; unsafe names become a sorted set. Response values are never URL-normalized. Unsupported fields, duplicate JSON keys, malformed Unicode, noninteger number tokens and unsafe integers are rejected. Input is limited to 64 KiB, JSON depth to 24 and the Question to 500 UTF-16 units.

## Connect and select the deployed profile

Install [PingRoom](https://pingroom.io/i), then:

```sh
npm run connect
npm run inspect
```

Open the displayed pairing link and grant a standard private room containing the deployment owner, with `pingroom:rooms:read` and `pingroom:questions:ask` capabilities. Pairing grants are server-managed; this starter sends no scope list. A legacy credential reporting insufficient scope needs reconnection. Verify the person in the app and put their exact member UUID and label in `config.json`. A name alone does not establish identity. To ask someone other than the account that connected the agent, that account must be the room owner/admin or the room must allow `everyone_can_trigger`. See the [official permissions](https://pingroom.io/agent.md).

Alternatively, copy `.env.example` to `.env` and supply both `PINGROOM_TOKEN` and `PINGROOM_ROOM`. A complete environment pair overrides saved credentials; partial or blank pairs fail.

```sh
npm run preview
npm start
# After the owner answers in PingRoom, read the original Question:
npm start
npm run status
npm run report
npm run export
```

Each run sends at most one direct Question or reads the active one once. It lasts 15 minutes. The owner chooses the deployed profile or Unknown. Only the exact target person's matching answer is accepted. Missing, Unknown, expired, cancelled or invalid answers withhold analysis.

PingRoom receives audit metadata, profile labels/references, owner UUID and hashes. The request reference, origin, method, unsafe header names, status and response fields remain local. Hashes do not conceal guessable data. Preview and local reports contain the full manifest.

## Read the result

`report` saves `.cors/report.json`; `export` saves `.cors/audit.json` after a known, verified selection. Both successful and failed audits include source evidence, policy/input hashes, answer provenance and `analysis.checks` with `pass` or `refusal` results. Unknown has no analysis and cannot be exported.

The supported checks are:

- A 200–299 status and an exact allow-origin match. `*` matches origins only when credentials mode is not `include`.
- Exact lowercase `true` for allow-credentials when mode is `include`.
- Valid token lists for allow-methods and allow-headers, even when a list is not needed. Duplicate fields append; up to 256 comma members per list are supported. Empty members are ignored under [HTTP list recipient rules](https://httpwg.org/specs/rfc9110.html#rule.extension).
- Case-sensitive method permission, the uppercase GET/HEAD/POST safelist, or a non-include wildcard. An absent method list supplies the request method when `useCorsPreflight` is true; a present empty list does not.
- Case-insensitive permission for every supplied unsafe header name. Wildcard permission works only without `include`. Authorization always requires an explicit entry.

Any refusal sets top-level `status: "failed"`. Passing sets `status: "complete"`, meaning only that this retained evidence passes the supported checks. `browserAccessVerified`, `authenticationVerified` and `serverChanged` remain false. Redirect processing, preflight caches/max-age, unsafe-name derivation, actual-response checks, exposed headers and real browser behavior are outside scope.

| Exit | Meaning |
| --- | --- |
| 0 | Completed audit, successful setup/preview or local inspection. Read the reported status. |
| 1 | Invalid input/configuration, transport/storage failure or refused export. |
| 2 | Failed audit, Unknown or terminal unresolved selection; diagnostic export also returns 2. |
| 3 | Pending/ready or interrupted work. |
| 4 | Question creation is uncertain. |

## Recover and adapt

Creation intent is saved before POST. A lost response never permits automatic resend:

```sh
npm run status
npm run find-id
npm run recover -- EXACT_QUESTION_UUID
```

Search is advisory. Recover only the original Question; room, target, asker, request, hashes, timestamps and answer must match. Keep uncertain state if no match is found. Pending and terminal Questions are never replaced automatically.

Keep `.cors/` intact. If a stale lock remains, confirm the previous process stopped before removing only `.cors/.lock`. Resolve uncertain pairing in Connected Agents before archiving pairing state. For new evidence, finish or resolve the previous session and archive its private state first. Mid-session input, configuration or credential changes fail closed and preserve earlier exports.

Connect your existing browser-capture exporter to `cors.json` and consume `.cors/audit.json` in a local incident report. Pure helpers are `validateInput`, `auditCors` and `corsPlan` in `src/cors.js`. Extend `POLICY` and tests together when adding protocol scope. There is no server deployment or mutation adapter to run.

Credentials, `.env`, `config.json`, `cors.json`, `.pingroom/` and `.cors/` are ignored by Git. MIT licensed.
