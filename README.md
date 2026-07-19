# certfleet

certfleet is a self-hosted ACME certificate orchestrator. It obtains TLS
certificates and deploys them to systems that cannot renew themselves:
load balancers, firewalls, appliances. Single static binary, YAML
configuration, state in one SQLite file. Private keys are generated
locally and never leave your network; only CSRs go to the CA.

Built for the shrinking certificate lifetimes mandated by CA/Browser
Forum ballot SC-081v3 (200 days from March 2026, 100 days from March
2027, 47 days from March 2029): renewal scheduling follows ACME Renewal
Information (ARI, RFC 9773) whenever the CA provides it.

## What it does

- Obtains certificates from any ACME CA (configurable directory URL),
  including enterprise CAs that require External Account Binding
  (HARICA/GEANT TCS, Sectigo).
- Solves DNS-01 challenges through any of lego's DNS providers, or HTTP-01
  served in-process.
- Renews at the CA-suggested time (ARI) or, without ARI, when a
  configurable fraction of lifetime remains (default 1/3), with jitter.
  Renewal orders carry the RFC 9773 `replaces` field; at Let's Encrypt
  that exempts them from rate limits.
- Deploys via connectors:
  - `local`: writes cert/key/chain/bundle files with correct permissions,
    atomically, then runs a reload command (nginx, HAProxy, ...).
  - `ssh`: copies files over SFTP (key auth only, strict host key
    verification) and runs a remote reload command.
- Verifies after deploying: connects to the configured endpoint, fetches
  the served certificate, and confirms it is the newly issued one,
  retrying for a configurable window.
- Records every renewal and deployment in the SQLite state database as an
  audit trail.
- Runs as a daemon (systemd) or one-shot from cron; both take a lock so
  they cannot run concurrently.
- Serves a built-in web UI from the daemon: dashboard, per-certificate
  audit trail, and exactly two actions (renew now, redeploy). The UI
  never edits configuration and never displays key material.

## Install

```
make build          # CGO_ENABLED=0, produces ./certfleet
```

Requires Go 1.25 or later to build. The binary is statically linked; copy
it to the target host, nothing else is needed. It is large (roughly 60 MB
stripped) because it embeds ACME clients for every lego DNS provider.

## Quick start

```
certfleet init -config /etc/certfleet/certfleet.yaml
# edit /etc/certfleet/certfleet.yaml: CA, email, DNS provider credentials

certfleet add -name edge-lb -ca letsencrypt \
    -domains example.com,www.example.com -dns cf
# edit /etc/certfleet/certs.d/edge-lb.yaml: add deploy targets

certfleet issue          # obtain + deploy + verify everything configured
certfleet status         # table of certificates, schedules, deployments
certfleet daemon         # or a systemd unit, see examples/
```

Cron instead of the daemon:

```
17 * * * * certfleet renew -log-json || logger -t certfleet "renew failed"
```

Exit codes: 0 success or nothing to do, 1 at least one operation failed,
2 configuration or usage error. Logs are structured (text or JSON) on
stderr.

## Configuration

Full example in [examples/certfleet.yaml](examples/certfleet.yaml).

```yaml
state: /var/lib/certfleet/state.db

acme:
  - name: harica
    directory: https://acme.harica.gr/acme/directory
    email: ops@example.com
    eab:
      kid: env:HARICA_EAB_KID
      hmac: env:HARICA_EAB_HMAC

dns:
  - name: cf
    provider: cloudflare
    credentials:
      CLOUDFLARE_DNS_API_TOKEN: env:CF_API_TOKEN

renewal:
  fraction: 0.3333
  jitter: 8h
  check_interval: 1h

certificates:
  - name: edge-lb
    ca: harica
    domains: [example.com, www.example.com]
    key_type: ec256
    challenge: {type: dns-01, dns: cf}
    deploy:
      - connector: ssh
        host: lb1.internal
        user: certdeploy
        key_file: /etc/certfleet/id_ed25519
        known_hosts: /etc/certfleet/known_hosts
        files: {bundle: /etc/haproxy/certs/edge-lb.pem}
        reload: systemctl reload haproxy
        verify: {address: "example.com:443"}
```

Rules worth knowing:

- Secrets are `env:NAME` references, resolved from the process
  environment at startup. Plaintext secrets in the YAML are rejected.
- Certificate definitions can live in the main file or as drop-ins under
  `certs.d/` next to it; `certfleet add` scaffolds drop-ins and never
  rewrites your main file.
- `files` maps roles to paths: `cert`, `chain`, `fullchain`, `key`, and
  `bundle` (fullchain + key in one file, as HAProxy expects). Key-bearing
  files default to mode 0600, others to 0644.
- The ssh connector requires `known_hosts` or a pinned `host_key`. There
  is no way to skip host key verification; a mismatch is a hard failure.
- `verify.address` enables the post-deploy probe. SNI defaults to the
  certificate's first domain; the probe retries for `window` (default
  30s) to give reloads time to land.

## Web UI

The daemon serves the UI when a `web:` section is configured:

```
certfleet hash-password        # paste the output into web.password_hash
certfleet daemon               # UI on https?://127.0.0.1:9663
```

The UI observes and triggers, nothing more: a health dashboard, the full
renewal and deployment history per certificate, and two buttons - "renew
now" (per-certificate cooldown, default 10m) and "redeploy". Actions run
through the same engine and lock as the CLI and are recorded in the audit
trail with trigger `manual`. There is no configuration editing, no
secret display, and no way to add targets from the browser.
`GET /healthz` answers unauthenticated with liveness only.

Access patterns, most to least recommended:

- **SSH tunnel (default setup).** Keep `listen: 127.0.0.1:9663` and run
  `ssh -L 9663:127.0.0.1:9663 certhost`, then browse
  `http://127.0.0.1:9663`. Password auth still applies.
- **LAN exposure.** Requires TLS: certfleet refuses to bind non-loopback
  without it. Bootstrap with `certfleet web-cert` (self-signed), then set
  `web.tls` and `listen: 0.0.0.0:9663`.
- Never expose the UI to the public internet.

Login is rate-limited per client IP with exponential backoff; the limiter
keys on the TCP peer address and deliberately ignores `X-Forwarded-For`,
so do not put the UI behind a reverse proxy and expect per-client limits.
Sessions live in memory: restarting the daemon logs you out.

### Let certfleet manage its own UI certificate

The UI reloads its certificate from disk on every TLS handshake, so a
certfleet-managed certificate for the UI needs no reload command at all:

```yaml
certificates:
  - name: certfleet-ui
    ca: letsencrypt
    domains: [certs.internal.example.com]
    challenge: {type: dns-01, dns: cf}
    deploy:
      - connector: local
        files:
          fullchain: /etc/certfleet/ui.pem
          key: /etc/certfleet/ui.key
```

Bootstrap with `certfleet web-cert` so the daemon can start, and the
first renewal replaces the self-signed pair automatically.

## Security model

- The state database contains account keys and certificate private keys.
  Because it runs in WAL mode, the state is three files - `state.db` plus
  the `-wal` and `-shm` sidecars - all created 0600 in a 0700 directory.
  Protect and back up the whole directory like certbot's /etc/letsencrypt;
  a backup that misses the `-wal` file loses the latest transactions. An
  attacker with file read on the host gets the keys in either layout -
  the single database buys atomicity, one backup path, and
  redeploy-without-reissue.
- A fresh private key is generated for every renewal.
- Key material is never logged. The web UI cannot display or export it:
  its view models contain no key bytes by construction, and a test walks
  every route asserting no response ever carries a private-key marker.
- A hijacked web session yields fleet metadata and the ability to trigger
  renewals/redeploys (bounded by the cooldown) - not keys, not config
  changes, not command execution.
- DNS credentials and EAB secrets stay in the environment (systemd
  `EnvironmentFile`), never in config or database. The web password is
  stored only as an argon2id hash.
- The example systemd unit ships fully sandboxed (dedicated user,
  ProtectSystem=strict, empty capability set, syscall filter):
  `systemd-analyze security` scores it 1.5 "OK".

## Testing

```
make test           # unit and integration tests, no network
make check          # gofmt, vet, staticcheck, gosec, govulncheck, tests
make e2e            # end-to-end against letsencrypt/pebble in Docker
```

The e2e run exercises real ACME against Pebble, including ARI scheduling
and renewal with the `replaces` linkage. Pebble validates nothing
(`PEBBLE_VA_ALWAYS_VALID`), so no DNS or public IP is needed. CI runs
`make check` plus the race-enabled test suite on every push.

## What it does not do yet

- No metrics, no notifications.
- The web UI observes and triggers only - no configuration editing, no
  multiple users or roles.
- No vendor connectors beyond `local` and `ssh` (F5, Fortinet, VMware are
  planned; the connector interface exists for exactly that).
- No per-certificate renewal policy overrides.
- No config hot-reload; restart the daemon after config changes.
- One credential set per DNS provider per process.
- The lock file requires a Unix-like OS; Windows is untested and
  unsupported.

## License

Apache-2.0. See [LICENSE](LICENSE). Design decisions are recorded in
[ARCHITECTURE.md](ARCHITECTURE.md).
