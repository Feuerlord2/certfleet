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

Everything else is standard library: CLI is `flag` with hand-rolled subcommand
dispatch (seven subcommands do not justify cobra's dependency tree), logging is
`log/slog`. Adding any new dependency requires justification here first.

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
internal/engine/        orchestration: issue -> store -> deploy -> verify; daemon loop
examples/               certfleet.yaml, systemd unit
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

State is one SQLite file (mode 0600, directory 0700), no external services.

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

### Threat model: private keys inside the state file

Account keys and certificate private keys are stored in the SQLite file.
This is equivalent to certbot's `/etc/letsencrypt` model: an attacker with
file-read access on the host gets the keys either way, whether they sit in
one database file or in a directory tree of PEM files. What the single file
buys us:

- exactly one path to permission (0600), back up, and audit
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
- On SIGTERM/SIGINT the daemon finishes the in-flight certificate operation
  (each operation has its own timeout), then exits cleanly.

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
health exit code), `daemon`.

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

## Out of scope for the MVP

Web UI, vendor connectors (F5/Fortinet/VMware), notifications, metrics,
multi-tenancy, licensing, config hot-reload (restart the daemon), Windows
support for the lock file.
