# certfleet architecture

This document records the design decisions approved for the MVP. Changes to
anything in here should update this file in the same commit.

## Problem statement

certfleet obtains TLS certificates via ACME and deploys them to systems that
cannot renew themselves: load balancers, firewalls, appliances. It targets
sysadmins operating a fleet of such systems. Design goals:

- single static binary
- YAML configuration
- private keys are generated locally and never leave the operator's network
  (only CSRs go to the CA; deployment pushes keys to hosts the operator owns)
- minimal, justified dependencies

## Dependencies

The complete list of direct dependencies, each with the reason it was chosen:

| Dependency | Role | Rationale |
|---|---|---|
| `github.com/go-acme/lego/v4` | ACME client library | The de facto Go ACME implementation. Used as a library, not shelled out to. Provides account management, External Account Binding (`registration.RegisterWithExternalAccountBinding`), configurable directory URL (`lego.Config.CADirURL`), ~100 DNS-01 providers, in-process HTTP-01 (`http01.NewProviderServer`), and full RFC 9773 ARI support (`Certifier.GetRenewalInfo`, `ObtainRequest.ReplacesCertID`, `certificate.MakeARICertID`) since v4.16. The v5 module exists but is new; v4 is the battle-tested line. |
| `github.com/goccy/go-yaml` | YAML parsing | `gopkg.in/yaml.v3` was archived in April 2025 and its maintainer explicitly labeled it unmaintained. goccy/go-yaml is the actively maintained successor: zero transitive dependencies, better YAML test-suite conformance, and error messages that point at the offending line. Shipping a new tool on an archived parser is not defensible. |
| `modernc.org/sqlite` | State storage | Pure-Go, CGO-free SQLite driver. This is what makes `CGO_ENABLED=0` static builds and trivial cross-compilation possible. Trade-off: roughly 10%–2x slower than the CGO driver `mattn/go-sqlite3`, which is irrelevant at certfleet's write volume (a handful of rows per renewal). |
| `golang.org/x/crypto` | SSH transport | Standard Go SSH implementation; also provides `ssh/knownhosts` for strict host key verification. |
| `github.com/pkg/sftp` (v1) | SFTP on top of SSH | `x/crypto/ssh` has no file-transfer layer. pkg/sftp v1 is the standard, maintained implementation. The v2 module is pre-release alpha and is deliberately not used. |
| `golang.org/x/term` | Terminal password entry | `certfleet hash-password` reads the admin password from the terminal, never from argv or the environment. Same Go-project provenance as x/crypto; was already in the module graph indirectly. |

Everything else is standard library: CLI is `flag` with hand-rolled subcommand
dispatch (nine subcommands do not justify cobra's dependency tree), logging is
`log/slog`, the web UI is `net/http` + `html/template` + `embed` (no router,
no session library, no JS toolchain), and password hashing is
`golang.org/x/crypto/argon2`. Adding any new dependency requires justification
here first.

## Package layout

```
cmd/certfleet/          main + one file per subcommand (thin: parse flags, call engine)
internal/config/        YAML schema, env-var reference resolution, validation
internal/store/         SQLite persistence, embedded schema migrations
internal/acmeclient/    lego wrapper: account registration (incl. EAB), orders, ARI queries
internal/policy/        renewal decision logic - pure functions, no I/O, no clock access
internal/connector/     Connector interface, Material type, registry
internal/connector/local/
internal/connector/sshconn/
internal/verify/        post-deploy TLS probe (shared by both connectors)
internal/lockfile/      exclusive lock preventing concurrent certfleet invocations
internal/engine/        orchestration: issue -> store -> deploy -> verify; daemon loop;
                        serialized operation runner shared by ticker and web actions
internal/web/           built-in web UI: hardened http.Server, auth/sessions/CSRF,
                        embedded templates and assets, PEM-free view models
examples/               certfleet.yaml, hardened systemd unit
test/e2e/               docker-compose (pebble + challtestsrv), build-tagged e2e test
```

Everything lives under `internal/`: nothing is a public API until the
connector interface has proven itself. `policy` is deliberately free of I/O
and clock access so renewal logic is fully table-testable.

## Connector interface

```go
type Material struct {
    CertPEM, ChainPEM, KeyPEM []byte
    Leaf *x509.Certificate // parsed leaf, for fingerprint comparison
}

type Connector interface {
    Name() string
    Deploy(ctx context.Context, m Material) error
    Verify(ctx context.Context, m Material) error
}

func Register(name string, f Factory)
type Factory func(targetCfg []byte) (Connector, error) // raw YAML subtree
```

Each connector decodes its own YAML subtree, so vendor connectors (F5,
Fortinet, ...) can add configuration fields without touching core. The
registry follows the `database/sql` driver pattern.

`Verify` is on the interface even though both MVP connectors implement it with
the same shared TLS probe: "deployment is not done until proven live" is a
first-class part of the contract, and future connectors (e.g. an F5 connector)
will verify through a management API instead of a TLS probe.

The MVP ships exactly two connectors:

- **local** — writes cert/key/chain to configured paths, then runs a reload
  command. Writes are atomic: temp file in the target directory, fsync,
  rename, fsync of the directory. If every target file already has the
  desired content, the write and the reload command are skipped, keeping
  daemon ticks idempotent. Key files default to mode 0600, certificate files
  to 0644, both overridable.
- **ssh** — copies files to a remote host via SFTP (key-based auth only) and
  runs a remote reload command. The same atomic-write and skip-if-current
  logic applies (temp file + rename via SFTP `posix-rename`).

### SSH host key policy

Strict host key verification is mandatory. The connector accepts host keys
from a `known_hosts` file (path configurable) and/or a single pinned host
public key in the target config. A host key mismatch or an unknown host is a
hard connection failure. There is no `InsecureIgnoreHostKey` code path and no
flag to disable verification; this is deliberate and will not change.

## Data model

State is one SQLite database (WAL mode), no external services. Because of
WAL, "the state file" is really three files: `state.db` plus the `-wal` and
`-shm` sidecars, all mode 0600 inside a 0700 directory (enforced by the
store and asserted by a test). Backups must capture the directory, not just
`state.db` - a copy taken mid-write without the `-wal` file loses the most
recent transactions.

```
accounts      id, name, directory_url, email, eab_kid, key_pem, uri, created_at
certificates  id, name UNIQUE, account_name, domains, key_type, cert_pem, chain_pem,
              key_pem, serial, not_before, not_after, ari_window_start, ari_window_end,
              ari_next_check, renew_at, updated_at
renewals      id, cert_name, trigger (initial|due|ari|manual), started_at, finished_at,
              success, error, old_serial, new_serial, new_not_after
deployments   id, renewal_id, cert_name, target, connector, started_at, finished_at,
              success, error, verified, verify_error, leaf_sha256
```

`renewals` and `deployments` are append-only; together they are the audit
trail. Timestamps are stored as RFC 3339 UTC strings so the state file is
inspectable with the sqlite3 CLI.

### Threat model: private keys inside the state database

Account keys and certificate private keys are stored in the SQLite database
(the 0600 `state.db` and, transiently, its 0600 WAL sidecar). This is
equivalent to certbot's `/etc/letsencrypt` model: an attacker with file-read
access on the host gets the keys either way, whether they sit in one
database directory or in a tree of PEM files. What the single database
buys us:

- exactly one directory to permission (0700, files 0600), back up, and audit
- atomic state: a cert and its key can never be written half-updated
- redeploy without reissue (the `deploy` subcommand needs the current key)

A fresh private key is generated locally for every renewal (key rotation by
default). Only CSRs are sent to the CA. Key material is never logged.

## Renewal policy

Context: CA/Browser Forum ballot SC-081v3 (adopted April 2025) reduces
maximum TLS certificate lifetime to 200 days on 2026-03-15, 100 days on
2027-03-15, and 47 days on 2029-03-15. Let's Encrypt's own schedule: the
opt-in `tlsserver` profile moves to 45-day certificates on 2026-05-13; the
default `classic` profile moves to 64 days in February 2027 and 45 days in
February 2028. certfleet is designed for that world, so ARI-first is the
default, not an afterthought.

1. **ARI first (RFC 9773).** If the CA's directory advertises `renewalInfo`,
   certfleet polls the renewal info for each certificate, honoring the
   server's `Retry-After` (persisted as `ari_next_check`; Let's Encrypt
   currently returns 6 hours). A uniformly random instant inside the
   suggested window is chosen and **persisted** as `renew_at`, so the choice
   is stable across daemon restarts and is re-rolled only when the CA moves
   the window. A window entirely in the past means "renew now" - that is how
   CAs signal urgent replacement ahead of a revocation. Renewal orders carry
   the `replaces` field with the RFC 9773 certificate ID; at Let's Encrypt
   this also exempts the order from rate limits. If the CA rejects the
   `replaces` value (e.g. `alreadyReplaced`), the order is retried once
   without it.
2. **Fallback without ARI.** Renew when remaining lifetime drops below
   `fraction` x total lifetime (default 1/3 - the Let's Encrypt/certbot
   heuristic, which self-scales: ~15.7 days early on a 47-day certificate),
   minus a persisted uniform jitter (default up to 8h) so a fleet does not
   renew in lockstep. ARI failures degrade to this fallback; they never block
   renewal.
3. **Daemon loop.** A plain ticker at `check_interval` (default 1h). Every
   tick is idempotent: issue missing certificates, refresh ARI where due,
   renew due certificates, deploy, verify, record. Failures are logged and
   recorded, and retried on the next tick. Trade-off: a ticker wastes a few
   wake-ups compared to precise timer scheduling, but it is trivially
   correct and restart-safe, and jitter already spreads load.
4. `renew` runs the same pass once and exits, for cron users.

## Post-deploy verification

After a target's reload command runs, certfleet connects to the configured
`address` (host:port), fetches the served certificate, and compares the
leaf's SHA-256 against the newly issued certificate. SNI defaults to the
certificate's first domain and is overridable per target. Because reloads
are not instantaneous, verification retries until it succeeds or a
configurable window elapses (default 30s) before recording failure. The
probe intentionally skips chain validation - it asserts identity ("is the
new cert being served"), not trust.

## Concurrency and shutdown

- A lock file (flock, non-blocking) next to the state database prevents the
  daemon and a cron-invoked `renew`/`issue`/`deploy` from running
  simultaneously; the second invocation fails fast with a clear error.
  SQLite `busy_timeout` is set as a backstop, not as the primary mechanism.
- Inside the daemon, all engine operations (ticker passes and web-triggered
  actions) serialize through a single-slot runner, so in-process concurrency
  mirrors the cross-process flock semantics.
- On SIGTERM/SIGINT the daemon finishes the in-flight certificate operation
  (each operation has its own timeout), shuts the web server down
  gracefully, then exits cleanly.

## Web UI

The MVP originally excluded a web UI; that decision was consciously revised.
The governing principle: **the UI is an observation-and-trigger surface, not
an admin surface.**

- It never creates or edits configuration, never displays or exports secret
  material (private keys, EAB HMACs, DNS tokens, session data), and never
  accepts file paths or shell-affecting input.
- Configuration, secrets, and connector definitions stay YAML + env exactly
  as before.
- The single-static-binary goal stays: templates and assets ship via
  `embed.FS`, pages are server-rendered `html/template`, there is no
  Node/npm toolchain and no external asset, and the only JavaScript is a
  few hand-written lines for dashboard auto-refresh.

### Placement and actions

The server runs inside `certfleet daemon` only. Rationale: the daemon holds
the flock for its lifetime, so a separate web process could never execute
actions; in-process, actions and the renewal ticker serialize on the same
single-slot runner. Actions are exactly two - "renew now" and "redeploy" -
POST-only, CSRF-protected, and asynchronous: the handler enqueues the
operation and redirects; the outcome lands in the ordinary audit trail with
trigger `manual` and appears on the auto-refreshing pages. If an operation
is already running, the trigger is rejected with a "busy" notice rather
than queued. Manual renewals additionally have a per-certificate cooldown
(default 10m) so a hijacked session cannot burn CA rate limits by
hammering the button.

### Authentication and sessions

Single admin user. The password is stored as an argon2id hash (RFC 9106
second recommended parameter set: t=3, m=64 MiB, p=4) in a PHC-format
string in the config; a hash is not secret material, so it is exempt from
the env-ref rule. `certfleet hash-password` generates it, reading the
password from the terminal - never argv, never the environment.

Sessions are server-side and in-memory: 32-byte `crypto/rand` tokens, idle
expiry (default 30m) and absolute expiry (default 12h), token rotation at
login (fixation defense), explicit logout. A daemon restart logs the admin
out; that is accepted so session state never touches the database.

Cookies are always `HttpOnly` + `SameSite=Strict`. The `Secure` flag is set
iff TLS is enabled: on plain loopback it protects nothing, and Safari/WebKit
does not reliably honor Secure cookies over `http://127.0.0.1`, which would
silently break the SSH-tunnel login.

Login rate limiting is per-IP exponential backoff (doubling from 1s, capped
at 5m), keyed on the TCP peer address only - `X-Forwarded-For` is
deliberately ignored, because certfleet's UI is not designed to sit behind
a reverse proxy and a spoofable header must never feed a limiter. Password
verification is constant-time and takes the same code path whether or not
the limiter would have refused.

### Transport

Default listen address is `127.0.0.1:9663`. Authentication is mandatory
whenever the UI is enabled, loopback or not. A non-loopback bind refuses to
start unless TLS is also configured; the error says exactly what is
missing. TLS is 1.3-minimum (a single admin on a modern browser; no cipher
suite matrix to defend). The certificate is loaded via
`tls.Config.GetCertificate`, re-reading the configured cert/key from disk
on every handshake, so certfleet can manage its own UI certificate with the
local connector and the renewal goes live on the next handshake with no
reload at all. `certfleet web-cert` generates a self-signed bootstrap pair.

HSTS is deliberately omitted: with self-signed or private-CA UI
certificates HSTS can hard-lock the operator out of the UI; revisit only if
the UI certificate chains to a publicly trusted CA.

### Server hardening

`http.Server` runs with explicit ReadHeaderTimeout (5s), ReadTimeout (30s),
WriteTimeout (30s), IdleTimeout (2m), and MaxHeaderBytes (16 KiB); POST
bodies are capped with `MaxBytesReader` (4 KiB - the forms are tiny).
Shutdown is graceful and tied into the daemon's SIGTERM handling. Every
response carries `Content-Security-Policy: default-src 'none'; style-src
'self'; script-src 'self'; img-src 'self'; form-action 'self';
frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`;
authenticated pages additionally get `Cache-Control: no-store`. Every POST
requires the per-session CSRF token.

### Why the UI cannot exfiltrate keys

Handlers never see an engine or a raw store certificate row: they render
view models whose types contain only strings, times, and booleans - no
byte slices, no PEM. The read side of the UI is a narrow interface over
status rows and audit history, none of which carry key material. This is
enforced structurally (the types make the mistake unrepresentable in
handler code) and by a test that walks every registered route with an
authenticated session against a store that does contain real keys, and
asserts no response ever contains a private-key PEM marker - and that the
full security-header set (plus `no-store` on authenticated pages) is
present on every response.

### Deployment hardening

The example systemd unit runs certfleet as a dedicated user under
`ProtectSystem=strict` with explicit `ReadWritePaths`, an empty capability
bounding set, kernel/namespace/realtime/syscall restrictions
(`SystemCallFilter=@system-service`), `MemoryDenyWriteExecute` (safe: pure
Go, no JIT), and `UMask=0077`. Measured exposure score: **1.5 (OK)** with
`systemd-analyze security --offline` on systemd 255. Known trade-off,
documented in the unit: `NoNewPrivileges` rules out sudo-style local
reload commands, so the hardened unit fits ssh-connector fleets and local
setups where the certfleet user can perform the reload itself.

CI (and `make check`) gates every change on gofmt, `go vet`, staticcheck,
gosec, govulncheck, and the race-enabled test suite. gosec suppressions
are either globally excluded rule classes justified in the Makefile
(operator-configured paths and commands are the product's domain;
scaffolded config files are deliberately world-readable because secrets
are banned from them) or inline `#nosec` annotations with reasons.

### Revised threat model with the UI

An attacker who hijacks an admin session or learns the admin password
gains: read access to fleet metadata (certificate names, domains, serials,
expiry, schedules, renewal/deployment history) and the ability to trigger
renewals and redeploys - operational annoyance (reload churn, CA rate-limit
burn capped by the cooldown), not compromise. They do not gain private
keys, configuration changes, new deploy targets, or command execution. An
attacker with box access is exactly as powerful as before the UI existed;
the UI adds no key-bearing surface.

## Configuration

YAML. Secrets are env-var references only (`env:VAR_NAME`), resolved at
startup with fail-fast on unset variables; plaintext secrets in the config
file are rejected by validation. DNS provider credentials map onto lego's
per-provider environment variables, which keeps every lego DNS provider
available with zero per-provider code. Known limitation, accepted for the
MVP: one credential set per DNS provider per process.

Certificate definitions can live in the main file or as drop-in files under
`certs.d/` next to it. The `add` subcommand scaffolds a drop-in file rather
than rewriting the operator's hand-edited YAML (comments survive).

## CLI and operations

Subcommands: `init` (scaffold config + state), `add` (scaffold a cert
drop-in), `issue` (obtain + store + deploy + verify), `renew` (one-shot due
pass), `deploy` (redeploy stored cert, no reissue), `status` (table +
health exit code), `daemon` (renewal loop + web UI when configured),
`hash-password` (argon2id hash for the web UI), `web-cert` (self-signed
bootstrap pair for the web UI).

Exit codes: 0 = success or nothing to do; 1 = at least one operation failed;
2 = configuration or usage error. Logging is structured (`log/slog`) to
stderr, text by default, JSON with `--log-json`.

## Testing

- Table-driven unit tests: `policy` (ARI window selection, past windows,
  fallback fraction, jitter bounds, restart stability), `config` (env
  resolution, plaintext rejection, invalid YAML), connector registry.
- Integration test: local connector against a temp dir (content, key file
  mode 0600, reload execution, skip-if-current) and the verify probe against
  a local TLS listener.
- End-to-end: docker-compose with `ghcr.io/letsencrypt/pebble` +
  `pebble-challtestsrv`, build-tagged so `go test ./...` stays hermetic.
  Pebble runs with `PEBBLE_VA_ALWAYS_VALID=1`; the e2e test exercises the
  real ACME issuance and renewal flow, not challenge solving.
- Web UI: auth tests (backoff schedule, session idle/absolute expiry,
  fixation, logout), CSRF rejection, refusal to start on non-loopback
  without TLS or without a password hash, the no-key-egress +
  security-header route walk, a test that the WAL sidecar files are 0600,
  and an integration test driving login -> dashboard -> renew-now -> new
  `manual` audit-trail entry against the fake CA.
- Static analysis in CI and `make check`: gofmt, go vet, staticcheck,
  gosec, govulncheck, full test suite. Suppressions are annotated inline
  with the reason (e.g. the verify probe's intentional
  `InsecureSkipVerify`, the operator-supplied reload command).

## Out of scope

Vendor connectors (F5/Fortinet/VMware), notifications, metrics,
multi-tenancy, licensing, config hot-reload (restart the daemon), Windows
support for the lock file, multiple web users or roles, any
configuration-editing capability in the web UI.
