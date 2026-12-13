# Wyrtloom Dashboard — HTTP API Reference

Complete reference for the [`wyrtloom-dashboard-api`](https://github.com/codepilots/wyrtloom-dashboard-api)
HTTP API. The API is a secure, frontend-agnostic [axum](https://github.com/tokio-rs/axum)
service that composes the Wyrtloom sibling crates (kanban board, argon2 user
directory, TOFU client-auth scheme, SQLite persistence, config loader, call
logger) behind a **default-deny, typed router**.

This reference is verified against the source (`src/routes.rs`, `src/auth.rs`,
`src/session.rs`, `src/server.rs`). Every endpoint below is registered in the
single `route_table()` source of truth; there is no path that bypasses it.

For how a client produces the request signature, see
[`client-authoring.md`](./client-authoring.md). For the ecosystem-wide security
model, see [`security-overview.md`](https://github.com/codepilots/wyrtloom/blob/main/docs/security-overview.md).

---

## Base URL, content type, and conventions

- Default bind is `http://127.0.0.1:7878` (loopback). Loopback is a deployment
  rail, **not** an authentication boundary — every endpoint is authenticated
  regardless of bind address. Terminate TLS in a reverse proxy in front.
- All request and response bodies are `application/json`, except `PUT /api/config`,
  whose request body is raw TOML text.
- Every error response has the shape `{ "error": "<generic message>" }`. Error
  messages are deliberately generic and never leak which internal step failed.
- All non-`enroll` routes require the client-signature headers (see
  [Request authentication](#request-authentication)). All `Role(...)` routes
  additionally require a session bearer token.

---

## Authentication tiers (`RequiredAuth`)

Every route declares exactly one of three tiers (`src/auth.rs`):

| Tier | Meaning |
|------|---------|
| `PublicBootstrap` | No client signature, no session. Rate-limited. **Only** `POST /api/enroll`. |
| `ClientOnly` | Client signature required, but no user session. **Only** `POST /api/login`. Rate-limited. |
| `Role(Viewer\|Operator\|Admin)` | Client signature **and** a verified user session **and** the exact role. |

Roles are **non-hierarchical**: `Admin` does not imply `Operator` does not imply
`Viewer`. A user must hold the exact role the route requires. (A bootstrap admin
is therefore granted all three roles explicitly at provisioning time.)

A startup assertion (`assert_all_routes_gated`) plus a test guarantee that **only**
`/api/enroll` may be `PublicBootstrap` and **only** `/api/login` may be
`ClientOnly`; any mis-gated route panics the server at boot.

---

## Endpoint summary

| Method | Path | Required auth |
|--------|------|---------------|
| POST | `/api/enroll` | `PublicBootstrap` (rate-limited) |
| POST | `/api/login` | `ClientOnly` (rate-limited) |
| POST | `/api/logout` | `Role(Viewer)` |
| GET | `/api/contract` | `Role(Viewer)` |
| GET | `/api/board` | `Role(Viewer)` |
| GET | `/api/tasks/:id` | `Role(Viewer)` |
| POST | `/api/tasks` | `Role(Operator)` |
| POST | `/api/tasks/:id/transition` | `Role(Operator)` |
| POST | `/api/tasks/:id/claim` | `Role(Operator)` |
| POST | `/api/tasks/:id/block` | `Role(Operator)` |
| POST | `/api/tasks/:id/execute` | `Role(Operator)` |
| POST | `/api/tasks/:id/answer` | `Role(Operator)` |
| POST | `/api/tasks/:id/continue` | `Role(Operator)` |
| POST | `/api/tasks/:id/cancel` | `Role(Operator)` |
| GET | `/api/tasks/:id/changes` | `Role(Viewer)` |
| GET | `/api/tasks/:id/calls` | `Role(Operator)` |
| POST | `/api/tasks/:id/merge` | `Role(Operator)` |
| PUT | `/api/tasks/:id/skills` | `Role(Operator)` |
| GET | `/api/skills` | `Role(Viewer)` |
| POST | `/api/skills` | `Role(Admin)` |
| GET | `/api/skills/:name` | `Role(Operator)` |
| PATCH | `/api/skills/:name` | `Role(Admin)` |
| GET | `/api/skills/:name/record` | `Role(Operator)` |
| GET | `/api/skills/:name/versions/:checksum` | `Role(Operator)` |
| POST | `/api/skills/:name/accept` | `Role(Admin)` |
| POST | `/api/skills/:name/refuse` | `Role(Admin)` |
| POST | `/api/skills/:name/check` | `Role(Admin)` |
| GET | `/api/skill-checks` | `Role(Operator)` |
| POST | `/api/skill-checks/test` | `Role(Admin)` |
| GET | `/api/skill-sources` | `Role(Operator)` |
| POST | `/api/skill-sources/:name/search` | `Role(Admin)` |
| POST | `/api/skill-sources/:name/take-in` | `Role(Admin)` |
| POST | `/api/skill-folders/look` | `Role(Admin)` |
| POST | `/api/skill-folders/take-in` | `Role(Admin)` |
| GET | `/api/projects` | `Role(Viewer)` |
| POST | `/api/projects` | `Role(Admin)` |
| PUT | `/api/projects/:name` | `Role(Admin)` |
| DELETE | `/api/projects/:name` | `Role(Admin)` |
| GET | `/api/projects/:name/waiting` | `Role(Admin)` |
| POST | `/api/projects/:name/take-over` | `Role(Admin)` |
| POST | `/api/workspace/offers` | `Role(Admin)` |
| POST | `/api/workspace/look-again` | `Role(Admin)` |
| POST | `/api/providers/offers` | `Role(Admin)` |
| GET | `/api/workspace` | `Role(Admin)` |
| POST | `/api/workspace/enable` | `Role(Admin)` |
| GET | `/api/config` | `Role(Admin)` |
| PUT | `/api/config` | `Role(Admin)` |
| GET | `/api/settings` | `Role(Viewer)` |
| PATCH | `/api/settings` | `Role(Admin)` |
| POST | `/api/projects/:name/prepare` | `Role(Admin)` |
| GET | `/api/plugins` | `Role(Viewer)` |
| GET | `/api/logs` | `Role(Admin)` |
| GET | `/api/audit` | `Role(Admin)` |

---

## Endpoints

### POST `/api/enroll`

Trust-on-first-use enrollment of a client application. The **only** route reachable
without a client signature. Pins the client's public key against a single-use
bootstrap key.

- **Auth:** `PublicBootstrap` (rate-limited per source IP). No signature headers, no session.
- **Request body:**
  ```json
  {
    "api_key": "<single-use bootstrap key (hex), printed by --issue-bootstrap-key>",
    "client_name": "<human-readable client name>",
    "public_key_b64": "<base64 of the client's public key>"
  }
  ```
  `public_key_b64` is the raw public key, base64 (standard alphabet). It is either
  a 32-byte ed25519 key or a 65-byte SEC1-uncompressed P-256 point (`0x04 ‖ X ‖ Y`);
  the algorithm is auto-detected by length.
- **Success — `200 OK`:** the enrollment credential returned by the TOFU scheme
  (carrying the assigned `client_id`, which equals `SHA-256(public_key)`).
- **Errors:**
  - `400 Bad Request` — `public_key_b64` is not valid base64.
  - `401 Unauthorized` — enrollment rejected (bad/spent bootstrap key, bad name,
    or pin mismatch — collapsed to one generic message; the failing step is never disclosed).
  - `429 Too Many Requests` — rate limited.
  - `413 Payload Too Large` — body over 64 KiB.

### POST `/api/login`

Authenticate a human user and mint a session token. Requires a valid client
signature but no existing session.

- **Auth:** `ClientOnly` (rate-limited per source IP). Client-signature headers required.
- **Request body:**
  ```json
  { "username": "<string>", "password": "<string>" }
  ```
- **Success — `200 OK`:**
  ```json
  { "token": "<base64(payload_json).hex(stamp)>", "exp_unix": 1700000000 }
  ```
  `token` is the session bearer to send on `Role(...)` routes. `exp_unix` is the
  absolute expiry (Unix seconds); default TTL is 30 minutes.
- **Errors:**
  - `401 Unauthorized` — invalid credentials (also returned for unknown, disabled,
    or locked-out accounts — all timing-uniform; a per-account lockout arms after 5
    failures for 300 s).
  - `429 Too Many Requests` — rate limited (token bucket, before argon2 work).
  - `413 Payload Too Large` — body over 64 KiB.
  - `500 Internal Server Error` — auth task failed (internal).

Password verification is argon2id, run on a blocking thread under a concurrency
semaphore so a login burst cannot exhaust CPU.

### POST `/api/logout`

Revoke the current session. Requires a valid session (any role ≥ Viewer).

- **Auth:** `Role(Viewer)` (client signature + session).
- **Request body:** none.
- **Success — `200 OK`:** `{ "ok": true }`
- **Behavior:** adds the session's exact nonce to the durable `revoked_sessions`
  denylist until `exp_unix` (the authoritative, cross-restart revocation), and
  best-effort invalidates the in-process stamp.
- **Errors:**
  - `401 Unauthorized` — missing/invalid session, or no session present.
  - `500 Internal Server Error` — revocation write failed.

### GET `/api/contract`

Which version of this API the server speaks, so that a client can tell whether they fit.

- **Auth:** `Role(Viewer)`.
- **Success — `200 OK`:** `{ "contract": "wyrtloom.http", "version": { "major": 1, "minor": 0, "patch": 0 } }`. Additions raise `minor`, anything that
  breaks a client raises `major`. A server that answers `404` is from before this endpoint, and speaks 1.0.

### GET `/api/board`

List kanban tasks grouped by state into board columns.

- **Auth:** `Role(Viewer)`.
- **Query parameters:**
  - `states` (optional) — comma-separated state names. Valid names:
    `Backlog`, `Todo`, `Ready`, `Running`, `Blocked`, `Done`, `Archived`.
    Omitted or empty ⇒ all states. Query string is integrity-protected by the
    client signature.
- **Success — `200 OK`:**
  ```json
  { "columns": { "Todo": [ <task>, ... ], "Running": [ ... ] } }
  ```
  Keys are state names; values are arrays of task objects.
- **Errors:**
  - `400 Bad Request` — unknown state name in `states`.
  - `401 Unauthorized` / `403 Forbidden` — auth / role failure.
  - `500 Internal Server Error` — board listing failed.

### GET `/api/tasks/:id`

Fetch a single task by UUID.

- **Auth:** `Role(Viewer)`.
- **Path parameter:** `:id` — task UUID.
- **Success — `200 OK`:** the full task object. Besides its state and history it carries
  `prompt` (what the agent was last asked, or `null` for the title), `result` (the agent's answer,
  or `null`), `run_requested` (whether a requested run is waiting) and `question` (what a blocked
  agent is waiting to be told, or `null`): `{ "id", "reason", "can_retry", "asked_at", "plan" }`. A
  `plan` (or `null`) is a proposed split, with `parts` of `{ "title", "prompt" }`. The `reason` and
  the parts are model output, so display them as plain text, and every part in full. `parent` is the
  card this one was split from, `waiting_for` the parts it still waits for, and `run_when_ready`
  whether it runs once its dependencies are done.
- **Errors:**
  - `404 Not Found` — task not found (also returned for a malformed UUID path).
  - `401` / `403` — auth / role failure.

### POST `/api/tasks`

Create a new task. The actor is derived from the verified session user
(`human:<user_id>`), never from the body.

- **Auth:** `Role(Operator)`.
- **Request body:**
  ```json
  { "title": "<string>", "depends_on": ["<uuid>", "..."] }
  ```
  `depends_on` is optional (defaults to `[]`).
- **Success — `201 Created`:** `{ "id": "<uuid>" }`
- **Errors:**
  - `400 Bad Request` — task creation failed (e.g. invalid dependency).
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/transition`

Transition a task to a new state.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID.
- **Request body:**
  ```json
  { "to": "<TaskState>", "reason": "<optional string>" }
  ```
  `to` is one of the valid state names listed under [`/api/board`](#get-apiboard).
- **Success — `200 OK`:** `{ "ok": true }`
- **Errors:**
  - `400 Bad Request` — transition rejected (illegal transition / unknown task).
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/claim`

Claim a task for the current actor.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID.
- **Request body:** none.
- **Success — `200 OK`:** `{ "ok": true }`
- **Errors:**
  - `409 Conflict` — claim rejected (already claimed).
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/block`

Mark a task blocked with a human-supplied reason. `blocked_by` is recorded as the
verified human actor.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID.
- **Request body:**
  ```json
  { "reason": "<string>" }
  ```
- **Success — `200 OK`:** `{ "ok": true }`
- **Errors:**
  - `400 Bad Request` — block rejected.
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/execute`

Ask the host to run a task. Returns once the request is recorded; the host's worker runs it later.
Poll `GET /api/tasks/:id` until `run_requested` is `false` and `state` is not `Running`. The answer
is then in `result`, or the reason it stopped in `block_reason`.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID.
- **Request body:** `{ "prompt": "<optional string>", "when_ready": <optional bool> }`. An omitted or
  blank prompt uses the task's title. With `when_ready`, unfinished dependencies do not refuse the
  request: the task runs once they are done.
- **Success — `202 Accepted`:** `{ "task_id": "<uuid>", "status": "queued" }`, or `"waiting"`
- **Errors:**
  - `404 Not Found` — no such task.
  - `409 Conflict` — the task is running or finished, or its dependencies are not all done.
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/answer`

Answer a blocked agent's open question. The answer is recorded in the task's history and, for
guidance, sent to the LLM provider, so it must not contain secrets.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID.
- **Request body:** `{ "question_id": "<uuid>", "action": "<action>", "text": "<string>" }`

  | `action` | Effect | Success |
  |---|---|---|
  | `guide` | The agent continues with `text` (required, at most 8 KiB) | `202`, `"status": "queued"` |
  | `retry` | The agent tries again with the same messages | `202`, `"status": "queued"` |
  | `skip` | The task is marked `Done` | `200`, `"status": "done"` |
  | `stop` | The task stays `Blocked` and the question is closed | `200`, `"status": "stopped"` |
  | `approve` | The cards of the question's `plan` are created and queued | `202`, `"status": "split"` |

  `text` is allowed only with `guide`.
- **Success body:** `{ "task_id": "<uuid>", "status": "…" }`
- **Errors:**
  - `400 Bad Request` — missing, blank, over-long or unexpected `text`.
  - `404 Not Found` — no such task.
  - `409 Conflict` — the question is no longer open (answered, or the task moved on), no retries are
    left (`can_retry` is `false`), a dependency is no longer done, or the split now breaks a limit.
  - `401` / `403` — auth / role failure.

### POST `/api/tasks/:id/continue`

Queue a task whose run has ended to go on with the same conversation. Offer it where the task's
`can_continue` is true.

- **Body:** `{ "text": "…" }`, where `text` is optional guidance of at most 8 KiB. It is kept in the history.
- **Success — `202 Accepted`:** `{ "task_id": "<uuid>", "status": "queued" }`
- **Errors:**
  - `400 Bad Request` — the guidance is too long.
  - `404 Not Found` — no such task.
  - `409 Conflict` — there is nothing to continue, or dependencies are not done.

### POST `/api/tasks/:id/cancel`

Take back a run that is queued or waits for dependencies, or stop a task that waits for its parts. The
latter also cancels everything below it that has not started; a running task
stops after its current model call.

- **Auth:** `Role(Operator)`.
- **Path parameter:** `:id` — task UUID. No body.
- **Success — `200 OK`:** `{ "task_id": "<uuid>", "status": "cancelled" }`
- **Errors:**
  - `404 Not Found` — no such task.
  - `409 Conflict` — there is nothing to cancel.
  - `401` / `403` — auth / role failure.

### GET `/api/projects`

- **Auth:** `Role(Viewer)`.
- **Success — `200 OK`:** `{ "projects": ["<name>", …] }`, empty if none are set up. Use a name in
  `POST /api/tasks` as `"work": { "project": "<name>", "files": ["src/a.rs"], "reads": ["docs"] }`.
  An unknown project or an unusable path is refused with `400`.

### POST `/api/projects`, PUT and DELETE `/api/projects/:name`

Add, edit or remove a project. It applies at once and is saved to `wyrtloom.toml`.

- **Auth:** `Role(Admin)`.
- **Body to add:** `{ "name", "source", "workspace", "settings", "agreed" }`, from one of the [offers](#post-apiworkspaceoffers). `workspace` is its `plugin`, and `agreed` its `will`, word for
  word. The plugin is asked again, and nothing happens if it would now do something else. The older `{ "name", "path", "base" }` still adds a Git project (`base` defaults to `main`).
- **Body to edit:** `{ "path", "settings" }`, or the older `{ "path", "base" }`. None to remove.
- **Success — `200 OK`:** `{ "ok": true }`
- **Errors:** `400` — the name, path, repository or branch cannot be used, and the message says why;
  `404` — no such project; `409` — the name is taken, a card is using the project, or projects are
  turned off.

### POST `/api/workspace/offers`

What each workspace plugin that is on could do with a folder. Changes nothing, and is recorded in the audit log.

- **Auth:** `Role(Admin)`, as it tells what is on the server.
- **Body:** `{ "source": "/home/you/code/shop" }`. Addresses are understood, but no plugin takes them yet.
- **Success — `200 OK`:** `{ "offers": [{ "plugin", "title", "fit", "says", "will", "settings", "schema" }] }`, the best first. `fit` is `best`, `possible` or `no`. Show a person `will`: it is what
  happens at once if this is chosen. `schema` describes the project's settings as JSON Schema, and `settings` are suggestions for them.
- **Errors:** `400` — neither a full path nor an address, or a password in it; `409` — projects are turned off.

### POST `/api/workspace/look-again`

Look again whether projects that are switched off can be used, and whether the others still can.

- **Auth:** `Role(Admin)`. No body.
- **Success — `200 OK`:** `{ "ok": true }`. See `off` in `GET /api/workspace` for the result.

### GET `/api/projects/:name/waiting`

Merged work that is not in the person's own folder yet. Only with plugins that keep work apart from it, as the one for plain folders does.

- **Auth:** `Role(Admin)`.
- **Success — `200 OK`:** `{ "changes": { "commit", "files", "diff", … } }`, or `null` if nothing waits.

### POST `/api/projects/:name/take-over`

Put that work into the folder. Files that a person changed meanwhile are left alone.

- **Auth:** `Role(Admin)`.
- **Body:** `{ "commit" }`, from the answer above, so that only what was shown gets there.
- **Success — `200 OK`:** `{ "done": ["a.txt"], "left": ["b.txt"] }`
- **Errors:** `409` — more was merged meanwhile, or the project is switched off.

### POST `/api/providers/offers`

Which models the provider plugins find at an address, or without one, what all providers have that are set up. The server connects to them. Recorded in the audit log.

- **Auth:** `Role(Admin)`.
- **Body:** `{ "address": "http://localhost:11434" }`, or `{}` for all that are set up
- **Success — `200 OK`:** `{ "offers": [{ "provider", "title", "address", "models", "why" }] }`. A model's `price`, if known, is
  `{ "input", "output", "more_above" }` in US dollars for a million tokens; requests longer than `more_above` tokens cost more. With `in_plan`, a subscription pays for it. `why` says why there are none. Add one with `add_choices` in `PATCH /api/settings`:
  `{ "id", "provider", "address", "model", "context_tokens", "limit_usd", "then" }`. `then` lists the same model at others, with the same fields but `id` and `then`. `limit_usd` is in whole dollars a month, and needed for each that can cost money if there are several.
- **Errors:** `400` — the address cannot be used, or holds a password.

### Skills

Advice for agents that cards can be given. **All names, texts and paths in a skill are someone else's: show them as text.** Design: the core's `docs/skills.md`. Every change is recorded in the audit log.

| Request | Body | `200 OK` |
|---|---|---|
| GET `/api/skills` | | `{ "on", "skills": [{ "name", "description", "tokens", "needs", "current", "waiting", "on", "projects" }] }`. The outer `on` is false if the host keeps no skills |
| GET `/api/skills/:name` | | `{ "skill", "versions", "history" }`, newest first |
| GET `/api/skills/:name/record` | | `{ "record": { "versions": [{ "checksum", "runs" }], "passed_over", "without" }, "runs": [{ "title", "judgement", "run" }] }`. How cards went with it. `runs` in a version, and `without` for cards without any skill, are `{ "good", "mixed", "bad", "unknown" }`. The last 50 runs are named. `run.picked` says whether a plugin picked the skills in `run.given`, and not a person |
| GET `/api/skills/:name/versions/:checksum` | | `{ "files": { "SKILL.md": "…" } }`, with `null` for what is not text, and invisible characters spelt out |
| POST `/api/skill-folders/look` | | `{ "found": [{ "path", "name", "description", "held", "problem" }] }`, from the folders in the settings |
| POST `/api/skill-folders/take-in` | `{ "path" }`, as found | `{ "name", "checksum" }`. It then waits for a yes |
| POST `/api/skills` | `{ "text" }`, a whole `SKILL.md` | the same. The other files stay as in the version in use |
| POST `/api/skills/:name/accept` | `{ "checksum", "confirmed" }` | Agents get this version from now on. Also to go back to an earlier one |
| POST `/api/skills/:name/refuse` | `{ "checksum" }` | Agents never get it |
| POST `/api/skills/:name/check` | `{ "checksum" }` | `202`. It is checked soon, and the result is then in `reviews` of that version |
| GET `/api/skill-sources` | | `{ "sources": [{ "name", "title" }] }`: the plugins that look for skills on the web |
| POST `/api/skill-sources/:name/search` | `{ "text" }` | `{ "found": [{ "id", "name", "description", "by", "address", "about" }] }`, at most 20. The texts are strangers'. The search may be sent to the source, and is in the audit log. `502` if the source cannot be used now |
| POST `/api/skill-sources/:name/take-in` | `{ "id" }` | `{ "name", "checksum" }`. Downloads it; it then waits for a yes. Can take two minutes |
| GET `/api/skill-checks` | | `{ "on", "checkers": [{ "name", "model", "test" }], "without_yes": { "new", "updates" }, "passed", "testing", "checking", "done" }`. `test` is the last result for that model, or `null`. `testing` is `[done, all]` while a test runs. `done` grows with each version that was checked |
| POST `/api/skill-checks/test` | | `202`. Calls a model 20 times for each checker |
| PATCH `/api/skills/:name` | `{ "on", "projects" }`, either or both | |
| PUT `/api/tasks/:id/skills` | `{ "skills": ["a"] }`, `[]` for none, or `null` if nobody has chosen, and then a plugin may pick some, or the agent look for one | Also `skills` in `POST /api/tasks`. At most three |

- **`reviews`** in a version: `[{ "checker", "model", "at", "report": { "verdict", "why", "deeds": [{ "what", "verdict", "path", "quote" }], "needs" } }]`. A verdict is `fine`, `unsure` or `harmful`. The texts are a model's.
- **`origin`** in a skill and a version: `{ "source", "id", "version", "address" }` if it is from the web. Absent otherwise.
- **`unseen`** in a skill: the version in use was accepted after a check, and no person has agreed to it yet. Accepting it once more does that.
- **`needs`:** `[{ "kind", "which", "stated" }]`. `stated` is false if it was only found in the files.
- **Errors:** `400` — refused, with the reason. `404` — no such skill or version. `409` — skills are turned off, the card is running, nothing checks skills, or the version has lines to look at first or was found harmful:
  these are in `signs`, and `confirmed` says that the person has seen them.

### GET `/api/workspace`

- **Auth:** `Role(Admin)`, as it shows paths on the server.
- **Success — `200 OK`:** `{ "enabled", "restart_needed", "can_prepare", "projects": [{ "name", "path", "base",
  "workspace", "settings", "schema", "off", "waiting", "active", "open_cards", "in_use" }] }`. `off` says why a project cannot be used, and `waiting` counts files to take over. A project is not `active`
  if it is off, or the file was edited since the start.

### POST `/api/workspace/enable`

Allow Git and enable the workspace plugin in the config. Restart the host for it to take effect.

- **Auth:** `Role(Admin)`. No body.
- **Errors:** `409` — the config has no plugin for it.

### GET `/api/tasks/:id/changes`

What a task would change, while its question has `changes`.

- **Auth:** `Role(Viewer)`. The diff shows project files to every viewer.
- **Success — `200 OK`:** `{ "commit", "files": [...], "diff", "truncated" }`. The diff is model output:
  show it as text. Characters that a reader would not see are spelt out, as in `⟨U+202E⟩`.
- **Errors:** `404` — no such task; `409` — it has no changes to show, or its branch was altered.

### GET `/api/tasks/:id/calls`

The model calls made for a task, oldest first. An unknown task has none.

- **Auth:** `Role(Operator)`. A reply can quote files that the agent was shown.
- **Success — `200 OK`:** `{ "calls": [{ "model", "usage", "outcome", "at", "output", … }] }`. `output` is the
  reply, with invisible characters spelt out; show it as text. It is absent if there was no reply or it
  was not kept.

### POST `/api/tasks/:id/merge`

Merge those changes into the project's `wyrtloom/main` and mark the task done. To send them back or
discard them, use `answer` with `guide` or `stop`.

- **Auth:** `Role(Operator)`.
- **Body:** `{ "question_id": "<uuid>", "confirmed": false }`. The id makes sure that only the changes that were shown are merged.
  `confirmed` (optional) says that the person knows what the check found. Without it the answer is `409` if the check is Failing or
  Not checked, or found code that may do harm.
- **Success — `200 OK`:** `{ "task_id": "<uuid>", "status": "merged" }`
- **Errors:** `404` — no such task; `409` — the question is closed or has no changes, or the changes
  conflict, or the branch has moved or is checked out. The message says which.

### GET `/api/config`

Read the server's `wyrtloom.toml`. Reads only the host's own config
path — never a caller-supplied path (no traversal).

- **Auth:** `Role(Admin)`.
- **Success — `200 OK`:**
  ```json
  {
    "toml": "<the on-disk TOML, round-trippable back via PUT>",
    "security": {
      "file_read_prefixes": ["..."],
      "file_write_prefixes": ["..."],
      "network_allowlist": ["..."],
      "allow_shell": false,
      "allow_git": false,
      "allow_sandboxed_run": false
    }
  }
  ```
- **Errors:**
  - `500 Internal Server Error` — config load or serialise failed.
  - `401` / `403` — auth / role failure.

### PUT `/api/config`

Replace the server's `wyrtloom.toml`. The submitted TOML is parsed **and**
validated before saving to the fixed server path.

- **Auth:** `Role(Admin)`.
- **Request body:** raw TOML text (not JSON).
- **Success — `200 OK`:** `{ "ok": true }`
- **Errors:**
  - `400 Bad Request` — invalid configuration (parse or validation failure).
    The internal parser/validator detail is recorded server-side (audit chain)
    but never echoed to the client.
  - `500 Internal Server Error` — config save failed.
  - `401` / `403` — auth / role failure.
  - `413 Payload Too Large` — body over 64 KiB.

Validation rejects path-traversal (`..`) in file capabilities and prefixes,
SAFE-class plugins that declare capabilities, unknown TOML keys, and bad SemVer.

### GET `/api/settings`

Every setting of the core and its plugins, described well enough to make a form from. The format is in the core's
[settings.md](https://github.com/codepilots/wyrtloom/blob/main/docs/settings.md).

- **Auth:** `Role(Viewer)`. Keys are never included, only whether they are set.
- **Success — `200 OK`:** `{ "sections": [{ "id", "schema", "values" }], "plugins": [{ "id", "schema", "values", "contract", "version",
  "enabled", "permissions": ["..."], "locked": null }], "restart_needed" }`. `locked` says why a plugin cannot be turned on or off here.
- **Errors:** `404` — the host offers no settings.

### PATCH `/api/settings`

Change settings, for the next start of the host. All of it or nothing.

- **Auth:** `Role(Admin)`.
- **Body:** every key is optional. Send only what changes.
  ```json
  {
    "sections": { "check": { "enabled": true } },
    "plugins": { "wyrtloom-check-python": { "enabled": true, "settings": { "memory_mb": 1024 } } },
    "agreed": []
  }
  ```
- **Success — `200 OK`:** `{ "done": ["set [check] enabled to true"] }`
- **Errors:** `409` with `{ "error", "needs_agreement": ["..."] }` — show a person each of these. If they say yes, send the same body
  again with them as `agreed`, word for word. `400` — not allowed, or the host could not start with it; says why.

### POST `/api/projects/:name/prepare`

Download what checking the project's tests needs. Answers when that is done, which may take minutes.

- **Auth:** `Role(Admin)`. No body.
- **Success — `200 OK`:** `{ "result": "<text>" }`
- **Errors:** `400` — checks are off, there is no such project, another one is being prepared, or it failed; says why.

### GET `/api/plugins`

List the configured plugin manifests (from the same fixed config path).

- **Auth:** `Role(Viewer)`.
- **Success — `200 OK`:**
  ```json
  {
    "plugins": [
      {
        "name": "<string>",
        "version": "1.2.3",
        "class": "<Safe|Unsafe>",
        "enabled": true,
        "capabilities": "<debug-formatted capability set>"
      }
    ]
  }
  ```
- **Errors:**
  - `500 Internal Server Error` — config load failed.
  - `401` / `403` — auth / role failure.

### GET `/api/logs`

Return all entries of the host's call log.

- **Auth:** `Role(Admin)`.
- **Success — `200 OK`:** `{ "logs": [ <entry>, ... ] }`.
- **Errors:**
  - `500 Internal Server Error` — log read failed.
  - `401` / `403` — auth / role failure.

### GET `/api/audit`

Return the tamper-evident audit-chain snapshot plus a freshly-computed chain
verification flag.

- **Auth:** `Role(Admin)`.
- **Success — `200 OK`:**
  ```json
  { "chain_verified": true, "anchor_verified": true, "entries": [ <audit entry>, ... ] }
  ```
  `anchor_verified` is the result of `SecurityModule::verify_anchor()` at request
  time: the store's signed high-water mark is present, genuine, and exactly in
  step with the chain. `false` means the anchor record was lost or altered, the
  store could not be read, or an anchor update failed and the newest entries are
  not yet protected against truncation.
  `chain_verified` is the result of `SecurityModule::verify_chain()` at request
  time (detects in-place tampering, reordering, mid-chain deletion). `entries`
  carry only public identifiers — never tokens, passwords, or keys.
- **Errors:**
  - `401` / `403` — auth / role failure.

---

## Request authentication

Two independent layers gate requests. The verification order is security-audit
mandated and implemented in `src/auth.rs::enforce_inner`.

### Layer 1 — client-application signature (all non-`enroll` routes)

Trust-on-first-use asymmetric signing (`wyrtloom-clientauth-tofu`). The client
signs the **canonical request bytes** and sends four headers:

| Header | Value |
|--------|-------|
| `x-wyrtloom-client` | the enrolled `client_id` |
| `x-wyrtloom-timestamp` | Unix seconds (server enforces a ±skew window; default ±300 s) |
| `x-wyrtloom-nonce` | a fresh per-request nonce (server replay-checks) |
| `x-wyrtloom-signature` | lowercase hex of the signature over the canonical bytes |

**The server rebuilds the canonical bytes; it never trusts client-supplied
canonical bytes.** It takes the real request method and the full `path_and_query`
string (so query parameters are integrity-protected, not just the path), buffers
the body under the 64 KiB limit, computes `SHA-256(body)`, and reconstructs the
canonical via the shared `canonical_request(method, path, body_sha256, client_id,
timestamp, nonce)` encoder. This length-prefixes every field under a domain tag
(`wyrtloom-client-auth-v1`), so a signature binds unambiguously to
method/path/body/client/time/nonce with no field-boundary confusion. The same
encoder is used by every signer and verifier, so signed bytes are byte-identical
everywhere. On success the canonical bytes are stamped into the tamper-evident
audit chain.

- ed25519 signatures are 64-byte raw; P-256 signatures are raw `r ‖ s` and **must
  be low-s normalized** by the client (the verifier rejects high-s to remove ECDSA
  malleability).
- Failure → `401 Unauthorized` (`missing client auth` / `bad client auth` /
  `client auth failed` — all generic).

See [`client-authoring.md`](./client-authoring.md) for a step-by-step recipe to
construct these headers (including SEC1 key export, the canonical encoding, and
low-s normalization).

### Layer 2 — user session bearer (all `Role(...)` routes)

```
Authorization: Bearer <base64(payload_json)>.<hex(stamp)>
payload_json = { "user_id", "roles", "exp_unix", "nonce" }
```

The `stamp` is the `SecurityModule` HMAC over the exact `payload_json` bytes. The
embedded `roles` are **advisory only** — they are never trusted on verify.

**Verification order is load-bearing** (`verify_session`):

1. **`exp` is checked BEFORE any MAC work.** The clock is read fail-closed: a
   pre-epoch / rolled-back clock is treated as expired, never as time 0. `now >
   exp_unix` → `401 session expired`.
2. **MAC stamp validity** (constant-time compare) is checked **before** the
   revocation lookup, so distinct error responses cannot be used to probe which
   nonces are on the denylist. Invalid → `401 session invalid`.
3. **Durable revocation denylist, fail-closed.** `Revoked` → `401 session
   invalid`; a transient/uncertain store read (`Unknown`) → `503 revocation
   status unavailable` (never let a revoked token through during a store hiccup).
4. **Role re-fetch.** The user is re-fetched from the directory and its **current**
   roles + `active` flag are authoritative. Unknown user → `401`; `!active` →
   `401 user disabled`. A role change or account disable takes effect on the very
   next request.

Then **RBAC** compares the user's current roles to the route's required role.
Mismatch → `403 forbidden`.

### Rate limiting (login / enroll)

A per-source-IP token bucket (5-token burst, refilling 1 token/sec) guards
`POST /api/login` and `POST /api/enroll`. The check runs at the top of the auth
middleware — **before** body buffering, signature verification, and argon2 — so a
credential burst is cheaply shed. Over-limit → `429 Too Many Requests`.

### Body size limit

All request bodies are capped at **64 KiB** (`MAX_BODY_BYTES`), enforced both by a
`tower_http::RequestBodyLimitLayer` and by the same bound on the in-middleware
body buffering used for the signed body. Over-limit → `413 Payload Too Large`.

### CORS

Exact-origin only. Each entry in `cors_origins` is matched **exactly** via
`AllowOrigin::list`; the server never uses `Any` or request-mirroring. With no
configured origin, cross-origin access is denied (same-origin SPAs still work);
credentials are enabled **only** alongside an explicit origin list. Allowed
methods are `GET`, `POST`, `PUT`; allowed headers include `Authorization`,
`Content-Type`, and the four `x-wyrtloom-*` headers.

Every response also carries defence-in-depth security headers:
`Content-Security-Policy` (`default-src 'self'; script-src 'self'; object-src
'none'; base-uri 'none'; frame-ancestors 'none'`), `X-Content-Type-Options:
nosniff`, and `Referrer-Policy: no-referrer`, set `overriding` so handlers cannot
weaken them.

### Standard error model

| Status | Meaning |
|--------|---------|
| `400 Bad Request` | malformed body / unknown query value / invalid config |
| `401 Unauthorized` | client-signature or session auth failure (generic) |
| `403 Forbidden` | authenticated but lacking the required role |
| `404 Not Found` | task not found / unparseable id path |
| `409 Conflict` | claim rejected (already claimed) |
| `413 Payload Too Large` | body over 64 KiB |
| `429 Too Many Requests` | rate limited (login / enroll) |
| `500 Internal Server Error` | internal failure (store, serialise, save) |
| `503 Service Unavailable` | revocation status uncertain (fail-closed) |

All error bodies are `{ "error": "<generic message>" }`. Messages are intentionally
generic — credential and config internals are recorded server-side in the audit
chain (no secrets) but never echoed to the client.
