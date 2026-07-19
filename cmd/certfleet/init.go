package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/store"
)

const configTemplate = `# certfleet configuration.
# Secrets are env:NAME references, resolved from the process environment
# (systemd EnvironmentFile, cron env). Plaintext secrets are rejected.

state: /var/lib/certfleet/state.db

acme:
  - name: letsencrypt
    directory: https://acme-v02.api.letsencrypt.org/directory
    email: you@example.com
  # Enterprise CAs use External Account Binding:
  # - name: harica
  #   directory: https://acme.harica.gr/acme/directory
  #   email: you@example.com
  #   eab:
  #     kid: env:HARICA_EAB_KID
  #     hmac: env:HARICA_EAB_HMAC

dns: []
  # - name: cf
  #   provider: cloudflare            # lego provider code
  #   credentials:
  #     CLOUDFLARE_DNS_API_TOKEN: env:CF_API_TOKEN

renewal:
  fraction: 0.3333        # renew when this share of lifetime remains (no ARI)
  jitter: 8h              # random spread so fleets do not renew in lockstep
  check_interval: 1h      # daemon tick

# Built-in web UI, served by the daemon. Uncomment to enable; auth is
# always required, non-loopback listens additionally require tls.
# web:
#   listen: 127.0.0.1:9663
#   password_hash: ...    # generate with: certfleet hash-password

certificates: []
  # Define certificates here or as drop-ins in certs.d/ (see: certfleet add).
`

func (a *app) cmdInit(args []string) int {
	fs := a.flagSet("init")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}

	dir := filepath.Dir(a.cfgPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return a.fail(err)
	}
	if _, err := os.Stat(a.cfgPath); os.IsNotExist(err) {
		if err := os.WriteFile(a.cfgPath, []byte(configTemplate), 0o644); err != nil {
			return a.fail(err)
		}
		fmt.Fprintf(a.stdout, "created %s\n", a.cfgPath)
	} else if err == nil {
		fmt.Fprintf(a.stdout, "kept existing %s\n", a.cfgPath)
	} else {
		return a.fail(err)
	}

	dropins := filepath.Join(dir, config.DropinDir)
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.stdout, "ensured %s/\n", dropins)

	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		return a.fail(usageError{err})
	}
	st, err := store.Open(cfg.State)
	if err != nil {
		return a.fail(err)
	}
	st.Close()
	fmt.Fprintf(a.stdout, "state database ready at %s\n", cfg.State)
	fmt.Fprintf(a.stdout, "next: edit %s, then run: certfleet add\n", a.cfgPath)
	return exitOK
}
