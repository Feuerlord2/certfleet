# certfleet conventions

Read ARCHITECTURE.md first; it records the approved design decisions. Update
it in the same commit as any change that alters a recorded decision.

## Dependencies

Direct dependencies are limited to: lego/v4, goccy/go-yaml, modernc.org/sqlite,
golang.org/x/crypto, golang.org/x/term, pkg/sftp (v1). Do not add anything else
without asking the maintainer first and recording the justification in
ARCHITECTURE.md.

## Code

- Standard Go project layout; all packages under internal/ except cmd/.
- cmd/ stays thin: flag parsing and dispatch only, logic lives in internal/.
- internal/policy must stay free of I/O and clock access (inject time and
  randomness) so it remains fully table-testable.
- Comments only where intent is not obvious from the code. No decorative
  comments, no section banners, no restating what the next line does.
- Key material is never logged, never in error strings. Private key files are
  written 0600. New private key on every renewal.
- The web UI observes and triggers, nothing more: no config editing, no
  secret display, no file-path or shell-affecting input. Template view
  models must not contain byte slices or PEM; the route-walk test enforces
  this.
- SSH host key verification is strict and mandatory. Never add an
  InsecureIgnoreHostKey path, not even behind a flag or for tests.
- File deployment writes are atomic (temp file + rename + fsync) and
  skip-if-current so repeated runs are idempotent.
- Structured logging via log/slog to stderr. Exit codes: 0 success/no-op,
  1 operation failed, 2 config/usage error.

## Testing

- Table-driven tests for policy, config parsing, and the connector registry.
- Integration test for the local connector (temp dir, real files, real
  reload command).
- End-to-end tests run against letsencrypt/pebble via docker-compose in
  test/e2e and are build-tagged `e2e`; `go test ./...` must pass without
  Docker or network access.

## Git

- Small, logically separated commits with specific imperative messages
  ("Add ssh connector host key pinning", not "updates"). Never one giant
  commit.
- No claude/* branch names in this repository.

## Docs

README stays dry and concrete: what it does, a real config example, what it
does not do yet. No emojis, no marketing language, anywhere.
