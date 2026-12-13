# Changelog

All notable changes to `wyrtloom-dashboard-api` are documented here.

## [Unreleased]

### Added

- `GET /api/skill-checks`, `POST /api/skill-checks/test` and `POST /api/skills/:name/check`: what checks skills, its test, and checking a version again. `unseen` in a skill and `reviews` in a version. The contract is now 1.4.0.
- `GET /api/skill-sources`, `POST /api/skill-sources/:name/search` and `.../take-in`: skills from the web. `origin` in a skill, and `wish` in a question, if an agent asks for a skill. The contract is now 1.5.0.
- `picked` in the runs of `GET /api/skills/:name/record`: whether a plugin gave the card its skills. The contract is now 1.3.0.
- `GET /api/skills/:name/record`: how cards went with a skill. The contract is now 1.2.0.
- `/api/skills`, `/api/skill-folders` and `PUT /api/tasks/:id/skills`: look after skills, and give them to cards. The contract is now 1.1.0.
- `wyrtloom-client`, in `client/`: the types of requests and answers, which the server uses too, and a client for programs written in Rust.
- `GET /api/contract`: which version of the API the server speaks.
- `POST /api/providers/offers` without an address asks all providers in use. Models have a `price` and `in_plan`.
- A model choice can have `limit_usd` and `then`.
- `POST /api/workspace/offers`: what each workspace plugin could do with a folder. `POST /api/projects` takes the chosen offer, and still the old `{ name, path, base }`.
- `GET /api/projects/:name/waiting` and `POST /api/projects/:name/take-over`: put merged work into a plain folder.
- `POST /api/workspace/look-again`: try projects that are switched off again. `GET /api/workspace` says why they are.
- `POST /api/providers/offers`: the models that providers find at an address.
- `GET /api/providers`, `PUT /api/tasks/:id/provider`, and `provider` when a card is created.
- A card's question holds what plugins answered about its work, and whether merging needs a second yes.

### Changed
- **The dashboard is now a plugin of the `wyrtloom` host** (`server::Dashboard`, contract
  `wyrtloom.frontend`) and starts with `wyrtloom serve`. It no longer opens the board or call log,
  and no longer contains an LLM provider. Design and security review: [runtime.md](https://github.com/codepilots/wyrtloom/blob/main/docs/runtime.md).
- `POST /api/tasks/:id/execute` queues the task for the host's worker and answers `202` at once,
  instead of running the agent inside the request.
- Server options are `[plugin.settings]` in `wyrtloom.toml`. The binary only provisions:
  `--issue-bootstrap-key`, `--create-admin`, and `--audit-anchor-enroll`, which is now a one-shot
  action rather than a server flag.

### Added
- `GET /api/settings` (Viewer) and `PATCH /api/settings` (Admin): all settings with their descriptions, as the host and its plugins
  publish them. `POST /api/projects/:name/prepare` (Admin).
- `GET` and `PUT /api/config` give and take the file as it is, so comments are kept.
- A task's `question.changes.check` holds what the check of an agent's work found. `POST /api/tasks/:id/merge` takes `confirmed`,
  and refuses with `409` without it if the check failed, was not possible or found harmful code.
- `POST /api/tasks/:id/continue` (Operator): let a task whose run has ended go on, with optional guidance.
- `POST /api/tasks/:id/cancel` also stops a running task, after its current model call.
- `GET /api/tasks/:id/calls` (Operator): the model calls for a task, with the replies and the tools used.
- Managing projects (Admin): add, edit and remove them while the host runs, and turn them on for the next
  start. The config file keeps its comments, and every change is in the audit log.
- Project files: `POST /api/tasks` takes `work` (project, files, reads). `GET /api/projects`,
  `GET /api/tasks/:id/changes` (a diff with invisible characters spelt out) and
  `POST /api/tasks/:id/merge` (Operator) are new. The contract version is now 0.2.0.
- Split cards: questions carry the `plan` to approve, `answer` takes `approve`, and tasks carry
  `parent` and `waiting_for`. `POST /api/tasks/:id/cancel` (Operator) is new.
- `execute` takes `when_ready`, to run a task once its dependencies are done.
- `--set-password <USERNAME>` resets a password. It and `--create-admin` ask for the password at the
  terminal, unless `WYRTLOOM_ADMIN_PASSWORD` is set.
- `POST /api/tasks/:id/answer` (Operator): answer a blocked agent so that it continues, or skip or
  stop the task. Tasks carry the open `question`.
- Tasks carry `prompt`, `result` and `run_requested`.

### Security
- Passwords under 8 characters are refused when provisioning. A blank one used to be accepted.
- **Audit-chain anchoring.** The server keeps a signed high-water mark of the
  audit chain (entry count + chain head) in the persistence store and refuses to
  start if the audit file is shorter than it — detecting suffix truncation, which
  the chain alone cannot. Uses `SecurityModule::with_audit_anchor` with
  `PersistenceAuditAnchor` from `wyrtloom-core` (requires the core release that
  adds them).
- `GET /api/audit` gains `anchor_verified` (additive).
- New `--audit-anchor-enroll` action for one-time adoption on an existing audit file.

### Upgrade note
- An existing deployment with a non-empty audit file will **refuse to start**
  until `--audit-anchor-enroll` has been run once.
- Moving from the standalone server: see "Upgrading" in `docs/deployment.md`.
- Deleting or rotating the audit file now stops the server starting; see
  `docs/deployment.md`.

## [0.1.0] — initial release

First implementation of the secure, frontend-agnostic dashboard API.

### Added
- Default-deny **typed router**: every route declares a `RequiredAuth`
  (`PublicBootstrap` / `ClientOnly` / `Role`); a startup assertion plus the
  `route_gate_enumeration_no_default_open` test guarantee no route is reachable
  without the appropriate auth.
- Two-layer auth middleware:
  - **Client-signature layer** (TOFU ed25519 over canonicalised request bytes,
    body SHA-256 included); verified requests are stamped into the tamper-evident
    audit chain.
  - **User-session layer**: `base64(payload).hex(stamp)` bearer tokens with
    `exp` enforced before MAC verification, durable nonce revocation denylist,
    stamp validity, and per-request user/role/active re-fetch.
  - **RBAC** against the route's required `Role`, recording grant/deny decisions.
- Endpoints: enroll, login, logout, board, task get/create/transition/claim/block,
  config get/put, plugins, logs, audit (with `verify_chain` status).
- Startup wiring: `SqliteStore` shared as `Arc<dyn PersistenceProvider>` into the
  user directory and client-auth scheme; SQLite kanban board; keyed
  `SecurityModule` with a mandatory audit file.

### Security hardening (from the integration security audit)
- Loopback-only transport guard (`--insecure-allow-remote-http` to override),
  with a documented note that loopback is **not** an auth boundary.
- Mandatory audit file — fail closed if absent.
- Persisted 32-byte session/audit key file, created with `0600` if missing.
- Per-IP token-bucket rate limiting on `/login` and `/enroll`.
- Tokio `Semaphore` capping concurrent argon2 verifications; argon2 run on a
  blocking task.
- `RequestBodyLimitLayer` at 64 KiB; the auth layer buffers the signed body under
  the same limit.
- Exact-origin CORS via `AllowOrigin::list` (never `Any`/mirror); credentials
  only with an explicit origin list.
- Durable `revoked_sessions` collection, pruned past expiry.
- No secrets/tokens in audit `detail` — only public identifiers.

### Code-review fixes
- **Revocation fails closed**: `revocation_status` distinguishes a definite
  "not revoked" (store `NotFound`) from an uncertain store error; the latter
  rejects the request (`503`) instead of silently admitting a revoked token.
- **Clock failure fails closed**: session-expiry uses `now_unix_checked`; a
  pre-epoch/rolled-back clock rejects rather than treating "now" as 0 (which
  would accept every expired token).
- **No denylist-membership oracle**: the stamp MAC is verified *before* the
  revocation lookup, and a revoked token returns the same `session invalid` body
  as a bad MAC, so an unauthenticated caller cannot probe the denylist.
- **Precise logout invalidation**: the verified payload bytes are threaded
  through to `logout`, which invalidates the exact stamp instead of
  re-serialising (avoiding a stamp-drift / empty-payload fallback bug).
- Shared a single hex decoder across the session and client-auth paths.

### Second-pass security-audit fixes
- **Provisioning decoupled from the audit file**: the `--issue-bootstrap-key` /
  `--create-admin` subcommands now build the `SecurityModule` *without*
  `with_audit_file`, so they never open a second appender on the audit JSONL or
  re-anchor the chain. Previously they did, risking an audit-chain fork/corruption
  when run against a live server. `--audit-file` is now optional (server-only).
- **Audit chain verified at startup (fail closed)**: the server path explicitly
  calls `verify_chain()` after attaching the audit file and aborts startup with a
  clear error on failure, logging `audit chain verified, N entries` on success.
- **Documented single-writer provisioning**: README + a code comment note that
  provisioning is a second process sharing `store.db` and must run only while the
  server is stopped.
