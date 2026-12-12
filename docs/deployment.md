# Deploying the Wyrtloom dashboard (operator guide)

This guide is for **operators** standing up the Wyrtloom dashboard: the
`wyrtloom-dashboard-api` HTTP service and the `wyrtloom-dashboard-web` SPA. It
covers building, provisioning initial state, the dashboard's settings, the security
posture you must respect, and serving the web app.

See also: [getting-started.md](https://github.com/codepilots/wyrtloom/blob/main/docs/getting-started.md) for the repo map,
[configuration.md](https://github.com/codepilots/wyrtloom-config/blob/main/docs/configuration.md) for the `wyrtloom.toml` the API reads/writes,
and [dashboard-user-guide.md](https://github.com/codepilots/wyrtloom-dashboard-web/blob/main/docs/dashboard-user-guide.md) for the end-user view.

## Building

The Rust toolchain is not on the default `PATH`; export it first:

```sh
export PATH="/home/autumn/.hermes/profiles/coder/home/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH"
```

### API (`wyrtloom-dashboard-api`)

```sh
cargo build && cargo test && cargo clippy --all-targets
```

### Web (`wyrtloom-dashboard-web`)

Node 22 + npm:

```sh
npm install
npm run build      # type-check + production build → dist/
```

The production build emits a static `dist/` directory to be served by a reverse
proxy / static host (see "Serving the web SPA" below).

## Provisioning (run only while the host is stopped)

The `wyrtloom-dashboard-api` binary only provisions: **each action runs once and exits.** Run these
commands from this repo, with the same paths as the dashboard's `[plugin.settings]`. The examples
assume the shipped config and `D=$(realpath ../wyrtloom/dashboard-data)`. The path must not contain `..`, which
is refused.

> **Stop `wyrtloom serve` first.** Provisioning is a second process opening the same `store.db`.
> The single-use bootstrap guarantee (a per-process enroll lock) and the audit hash-chain both
> assume a **single writer**.

### Create the first admin

```sh
cargo run -- --store $D/store.db --create-admin alice
```

It asks for the password twice, without showing it. At least 8 characters are needed. For scripts,
set `WYRTLOOM_ADMIN_PASSWORD` **inline** for the one invocation; do not `export` it into a
long-lived or shared shell.

Because roles are **non-hierarchical** (Admin does not imply Operator does not
imply Viewer), the created admin is granted **all three roles** (Viewer +
Operator + Admin) so the account is fully operational.

### Reset a password

```sh
cargo run -- --store $D/store.db --set-password alice
```

This also lifts a lockout. Sessions that are already signed in stay valid until they expire. The
change is not in the audit log.

### Issue a single-use bootstrap enrollment key

The key is printed to stdout **once**; only its hash is stored. Give it to the one
client (e.g. the first browser) that will call `POST /api/enroll`:

```sh
cargo run -- --store $D/store.db --issue-bootstrap-key
```

Each first-run client needs its own single-use bootstrap key. Issue another when
you enroll another device.

## Running the dashboard

The dashboard is a plugin of the `wyrtloom` host ([design](https://github.com/codepilots/wyrtloom/blob/main/docs/runtime.md)). From the `wyrtloom` repo:

```sh
cargo run -- serve
```

That one process runs requested tasks and serves the dashboard. To run without the dashboard, set
`enabled = false` on its `[[plugin]]` entry. Only one `serve` may use a board at a time.

### Settings

In `wyrtloom.toml`, under the `wyrtloom-dashboard-api` entry's `[plugin.settings]`. Unknown keys are
refused. Changes apply at the next start.

| Key | Default | Purpose |
|------|---------|---------|
| `bind` | `127.0.0.1:7878` | Listen address. Must be loopback unless `insecure_allow_remote_http`. |
| `store` | `store.db` | SQLite persistence DB (users, clients, session revocations). |
| `session_key_file` | `session.key` | 32-byte session/audit key file. Generated `0600` if missing, reused thereafter. |
| `audit_file` | `audit.jsonl` | Tamper-evident audit JSONL. |
| `cors_origins` | `[]` | Exact allowed CORS origins. Empty ⇒ no cross-origin access. |
| `insecure_allow_remote_http` | `false` | Allow a non-loopback `bind` over plain HTTP. **Dangerous.** |

The shipped config keeps these files in `dashboard-data/`, which git ignores. The entry must also
declare, and `[security]` must allow, `file_write` for each file's directory and `network` for the
bind IP. The host refuses to start otherwise.

The board, call log and LLM provider are the host's: see `[storage]` and `[provider]`.

### Provisioning flags

| Flag | Purpose |
|------|---------|
| `--issue-bootstrap-key` | Issue a single-use bootstrap key, print it, exit. |
| `--create-admin <USERNAME>` | Create an admin, exit. Asks for the password, unless `$WYRTLOOM_ADMIN_PASSWORD` is set. |
| `--set-password <USERNAME>` | Replace a user's password, read in the same way, exit. |
| `--audit-anchor-enroll` | Once only: anchor an existing audit file that has no anchor yet, exit. Also needs `--session-key-file` and `--audit-file`. |
| `--store <PATH>` | The dashboard's store. Default `store.db`. |
| `--session-key-file <PATH>`, `--audit-file <PATH>` | Used only by `--audit-anchor-enroll`. |

### Upgrading from the standalone server

1. Stop the old server. Move its `store.db`, `session.key` and `audit.jsonl` into
   `dashboard-data/`, or point the settings at them.
2. Set `[storage] kanban_db` and `logger_db` to the files it used. The board is migrated in place.
3. Move `--bind` and `--cors-origin` values into `[plugin.settings]`.
4. Start `wyrtloom serve` instead.

`POST /api/tasks/:id/execute` now answers `202` at once; clients must follow the task for its result.

## Security posture

The dashboard API is a **local-first** backend whose threat model assumes the
socket is reachable by hostile local software and by browser-driven SSRF/CSRF
pivots, and that tokens may be stolen, replayed, or outlive a role change. The
following operator-facing rules follow from that.

### Loopback is NOT an authentication boundary

By default the API binds loopback only. **This is a deployment rail, not an auth
boundary** — any local process (or a browser SSRF/CSRF pivot) can reach a loopback
socket. Authentication therefore applies on **every** endpoint regardless of bind
address: every route except `POST /api/enroll` is client-signature gated, and
every route except `enroll` + `login` is session gated. The transport guard
(`insecure_allow_remote_http`) only prevents *accidental* remote plain-HTTP
exposure.

### Remote use needs a TLS-terminating reverse proxy

The API binds **plain HTTP**; it does not terminate TLS. A non-loopback bind over
plain HTTP is **refused** unless you set `insecure_allow_remote_http`. For any
remote access, put a **TLS-terminating reverse proxy** in front and keep the API
on loopback. Confidentiality/integrity of the transport is delegated to that
proxy.

### Security response headers at the serving layer

Every API response already carries, as defence-in-depth against XSS and
clickjacking:

- `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src
  'none'; base-uri 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`

The serving layer that fronts the **SPA** should send the **same** CSP and
`X-Content-Type-Options: nosniff` as real HTTP response headers. The SPA's
`index.html` ships a CSP `<meta>` tag as a fallback, but `frame-ancestors` is
**only** honoured when delivered as a response header — so the header is required
to actually deny framing.

### Key management — the session key is the root of trust

`session_key_file` is the **single root of trust for both session signing and
audit anchoring**. The same key signs session stamps and anchors the audit
hash-chain. Its compromise lets an attacker forge sessions **and** rewrite the
audit log. Therefore:

- Protect the file (`0600`, restricted host, backups treated as secrets). It is
  auto-generated with `0600` / `O_EXCL` if missing (an all-zero or wrong-length
  file is rejected).
- **Reuse the same key file across restarts** — sessions and the audit chain only
  survive a restart if the key is the same one that created them.

### Single-instance assumption

The API is designed to run as a **single instance / single writer**. Two pieces of
security-critical state are process-local, not shared:

- the client-auth **nonce replay cache** (a replayed request is only caught if the
  original was seen by the *same* process), and
- the **enroll / bootstrap lock** (serialises enrollment so a single-use bootstrap
  key cannot be redeemed twice concurrently).

**Do not horizontally scale this API as-is.** Running multiple instances behind a
load balancer would split this state. HA is out of scope for v0.1.

### Mandatory, verified audit file

The audit file is **required** to serve; the dashboard fails closed if it cannot be
opened. The hash-chained, `0600` audit file is **verified at startup**
(`verify_chain`) — a tampered or forked chain aborts the server rather than
serving silently. Keep the audit file `0600` and on durable storage.

### Audit anchor (truncation detection)

The server keeps a signed high-water mark of the audit chain — its entry count and
chain head — in the `store` database, and updates it after every audit entry. At
startup it refuses to serve if the audit file is **shorter than the anchor says**
(its newest entries were dropped), if the anchor does not verify, or if the store
cannot be read.

- **Upgrading an existing deployment:** an audit file written before anchoring has
  no anchor, and the server will refuse to start with `audit anchor missing`. Run
  the provisioning binary **once** with `--audit-anchor-enroll` and the three file
  paths, then start the host.
- **Keep the store and the audit file together in backups.** Restoring an older
  audit file against a newer store is reported as truncation.
- **Deleting or rotating the audit file** stops the server starting, by design.
  Retiring a log means also removing the `dashboard-api` record from the store's
  `audit_anchor` collection.
- **Limit:** the anchor is on the same host as the log. It defends against someone
  who can alter the audit file but not the store; an attacker who can write both
  can roll the anchor back to an older value.

### Other built-in controls (no operator action needed)

- Sessions are short-lived (default TTL 30 min); `exp` is enforced **before** any
  MAC work; a durable revocation denylist backs logout.
- User roles are **re-fetched every request** — disabling a user or changing roles
  takes effect on the very next request, regardless of an outstanding token.
- Per-IP rate limiting on `/login` + `/enroll`; an argon2 concurrency cap; a
  64 KiB body limit.
- Exact-origin CORS only (`cors_origins`); never `Any` or request-mirroring.
  Credentials are enabled **only** alongside an explicit origin list.

## Serving the web SPA

Build the SPA (`npm run build` → `dist/`) and serve the static files behind the
same reverse proxy that fronts the API. Recommended layout:

- Serve the SPA's `dist/` and the API under the **same origin** (the proxy fronts
  the loopback API and serves the static assets at the same host).
- Add that exact origin to the dashboard's `cors_origins` so credentialed
  session requests are accepted. With the same-origin layout this is mainly
  belt-and-braces.
- Send the CSP + `X-Content-Type-Options: nosniff` response headers from the
  serving layer (see above).

`VITE_API_BASE` controls the base URL the SPA calls; it **defaults to `/api`**
(same-origin). Point it elsewhere only if that origin is on the API's CORS
allowlist. (`VITE_DEV_API_TARGET` is a dev-only proxy target, e.g.
`http://127.0.0.1:7878`.)

The SPA enrolls its **own** non-extractable WebCrypto P-256 key in the browser and
signs every request itself — no edge signing component is needed and no signing
key is shipped in the bundle. You only need to hand the first-run user a
single-use bootstrap key (issued above) to complete enrollment.
