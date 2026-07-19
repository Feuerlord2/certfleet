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
- Records every renewal and deployment in the SQLite state file as an
  audit trail.
- Runs as a daemon (systemd) or one-shot from cron; both take a lock so
  they cannot run concurrently.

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

## Security model

- The state database contains account keys and certificate private keys.
  It is created 0600 in a 0700 directory; protect and back it up like
  certbot's /etc/letsencrypt. An attacker with file read on the host gets
  the keys in either layout - single-file state buys atomicity, one
  backup path, and redeploy-without-reissue.
- A fresh private key is generated for every renewal.
- Key material is never logged.
- DNS credentials and EAB secrets stay in the environment (systemd
  `EnvironmentFile`), never in config or database.

## Testing

```
make test           # unit and integration tests, no network
make e2e            # end-to-end against letsencrypt/pebble in Docker
```

The e2e run exercises real ACME against Pebble, including ARI scheduling
and renewal with the `replaces` linkage. Pebble validates nothing
(`PEBBLE_VA_ALWAYS_VALID`), so no DNS or public IP is needed.

## What it does not do yet

- No web UI, no metrics, no notifications.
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
