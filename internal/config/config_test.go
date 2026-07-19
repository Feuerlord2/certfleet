package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimalConfig = `
state: /tmp/certfleet-test.db
acme:
  - name: le
    directory: https://acme-v02.api.letsencrypt.org/directory
    email: ops@example.com
dns:
  - name: cf
    provider: cloudflare
    credentials:
      CLOUDFLARE_DNS_API_TOKEN: env:TEST_CF_TOKEN
certificates:
  - name: web
    ca: le
    domains: [example.com, www.example.com]
    challenge: {type: dns-01, dns: cf}
    deploy:
      - connector: local
        files: {fullchain: /tmp/fc.pem, key: /tmp/key.pem}
        reload: "true"
        verify: {address: "127.0.0.1:443"}
`

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		env     map[string]string
		wantErr string
		check   func(t *testing.T, c *Config)
	}{
		{
			name: "minimal valid with defaults",
			yaml: minimalConfig,
			env:  map[string]string{"TEST_CF_TOKEN": "x"},
			check: func(t *testing.T, c *Config) {
				if c.Renewal.Fraction != DefaultFraction {
					t.Errorf("fraction = %v, want default %v", c.Renewal.Fraction, DefaultFraction)
				}
				if c.Renewal.Jitter.Std() != DefaultJitter {
					t.Errorf("jitter = %v, want %v", c.Renewal.Jitter.Std(), DefaultJitter)
				}
				if c.Renewal.CheckInterval.Std() != DefaultCheckInterval {
					t.Errorf("check_interval = %v, want %v", c.Renewal.CheckInterval.Std(), DefaultCheckInterval)
				}
				cert := c.Certificates[0]
				if cert.KeyType != "ec256" {
					t.Errorf("key_type = %q, want ec256 default", cert.KeyType)
				}
				tgt := cert.Deploy[0]
				if tgt.Label != "local[0]" {
					t.Errorf("target label = %q, want local[0]", tgt.Label)
				}
				if len(tgt.Raw) == 0 || !strings.Contains(string(tgt.Raw), "fullchain") {
					t.Errorf("target raw YAML not captured: %q", tgt.Raw)
				}
			},
		},
		{
			name: "explicit renewal settings",
			yaml: strings.Replace(minimalConfig, "certificates:",
				"renewal: {fraction: 0.5, jitter: 1h, check_interval: 5m}\ncertificates:", 1),
			env: map[string]string{"TEST_CF_TOKEN": "x"},
			check: func(t *testing.T, c *Config) {
				if c.Renewal.Fraction != 0.5 || c.Renewal.Jitter.Std() != time.Hour || c.Renewal.CheckInterval.Std() != 5*time.Minute {
					t.Errorf("renewal = %+v", c.Renewal)
				}
			},
		},
		{
			name:    "unknown field rejected",
			yaml:    strings.Replace(minimalConfig, "state:", "stat: /x\nstate:", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: "unknown field",
		},
		{
			name:    "plaintext dns credential rejected",
			yaml:    strings.Replace(minimalConfig, "env:TEST_CF_TOKEN", "supersecret", 1),
			wantErr: "plaintext secrets are not allowed",
		},
		{
			name:    "unset env var rejected",
			yaml:    minimalConfig,
			env:     map[string]string{},
			wantErr: "TEST_CF_TOKEN is not set",
		},
		{
			name: "plaintext eab rejected",
			yaml: strings.Replace(minimalConfig, "email: ops@example.com",
				"email: ops@example.com\n    eab: {kid: abc, hmac: env:TEST_HMAC}", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x", "TEST_HMAC": "x"},
			wantErr: "plaintext secrets are not allowed",
		},
		{
			name: "eab with env refs accepted",
			yaml: strings.Replace(minimalConfig, "email: ops@example.com",
				"email: ops@example.com\n    eab: {kid: env:TEST_KID, hmac: env:TEST_HMAC}", 1),
			env: map[string]string{"TEST_CF_TOKEN": "x", "TEST_KID": "k", "TEST_HMAC": "h"},
			check: func(t *testing.T, c *Config) {
				if c.ACME[0].EAB == nil || c.ACME[0].EAB.Kid != "env:TEST_KID" {
					t.Errorf("eab = %+v, want env ref preserved unresolved", c.ACME[0].EAB)
				}
			},
		},
		{
			name:    "undefined ca reference",
			yaml:    strings.Replace(minimalConfig, "ca: le", "ca: nosuch", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: `ca "nosuch" is not defined`,
		},
		{
			name:    "undefined dns reference",
			yaml:    strings.Replace(minimalConfig, "dns: cf}", "dns: nosuch}", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: `challenge.dns "nosuch" is not defined`,
		},
		{
			name: "duplicate certificate name",
			yaml: minimalConfig + `
  - name: web
    ca: le
    domains: [other.example.com]
    challenge: {type: http-01}
    deploy: [{connector: local}]
`,
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: `duplicate certificate name "web"`,
		},
		{
			name:    "invalid key type",
			yaml:    strings.Replace(minimalConfig, "ca: le", "ca: le\n    key_type: dsa1024", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: `key_type "dsa1024"`,
		},
		{
			name:    "invalid duration",
			yaml:    strings.Replace(minimalConfig, "certificates:", "renewal: {jitter: soon}\ncertificates:", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: `invalid duration "soon"`,
		},
		{
			name:    "missing challenge type",
			yaml:    strings.Replace(minimalConfig, "challenge: {type: dns-01, dns: cf}", "challenge: {dns: cf}", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: "challenge.type is required",
		},
		{
			name:    "fraction out of range",
			yaml:    strings.Replace(minimalConfig, "certificates:", "renewal: {fraction: 1.5}\ncertificates:", 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: "renewal.fraction must be between 0 and 1",
		},
		{
			name:    "verify address without port",
			yaml:    strings.Replace(minimalConfig, `verify: {address: "127.0.0.1:443"}`, `verify: {address: "127.0.0.1"}`, 1),
			env:     map[string]string{"TEST_CF_TOKEN": "x"},
			wantErr: "verify.address must be host:port",
		},
		{
			name: "named target label",
			yaml: strings.Replace(minimalConfig, "- connector: local", "- connector: local\n        name: lb1", 1),
			env:  map[string]string{"TEST_CF_TOKEN": "x"},
			check: func(t *testing.T, c *Config) {
				if got := c.Certificates[0].Deploy[0].Label; got != "lb1" {
					t.Errorf("label = %q, want lb1", got)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := parse("certfleet.yaml", []byte(tt.yaml), nil)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, cfg)
			}
		})
	}
}

func TestWebConfig(t *testing.T) {
	const hash = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	withWeb := func(web string) string {
		return strings.Replace(minimalConfig, "acme:", web+"\nacme:", 1)
	}
	tests := []struct {
		name    string
		yaml    string
		wantErr string
		check   func(t *testing.T, c *Config)
	}{
		{
			name: "no web section stays nil",
			yaml: minimalConfig,
			check: func(t *testing.T, c *Config) {
				if c.Web != nil {
					t.Errorf("Web = %+v, want nil", c.Web)
				}
			},
		},
		{
			name: "loopback defaults applied",
			yaml: withWeb("web:\n  password_hash: " + hash),
			check: func(t *testing.T, c *Config) {
				w := c.Web
				if w.Listen != DefaultWebListen {
					t.Errorf("listen = %q", w.Listen)
				}
				if w.SessionIdle.Std() != DefaultSessionIdle || w.SessionMax.Std() != DefaultSessionMax {
					t.Errorf("session defaults = %v/%v", w.SessionIdle.Std(), w.SessionMax.Std())
				}
				if w.RenewCooldown.Std() != DefaultRenewCooldown {
					t.Errorf("cooldown = %v", w.RenewCooldown.Std())
				}
				if w.TLSEnabled() {
					t.Error("TLSEnabled must be false without tls section")
				}
			},
		},
		{
			name:    "auth mandatory even on loopback",
			yaml:    withWeb("web:\n  listen: 127.0.0.1:9663"),
			wantErr: "password_hash is required",
		},
		{
			name:    "hash must be argon2id",
			yaml:    withWeb("web:\n  password_hash: hunter2"),
			wantErr: "must be argon2id",
		},
		{
			name:    "non-loopback requires tls",
			yaml:    withWeb("web:\n  listen: 0.0.0.0:9663\n  password_hash: " + hash),
			wantErr: "refusing a non-loopback listen address",
		},
		{
			name:    "all-interfaces empty host is non-loopback",
			yaml:    withWeb("web:\n  listen: \":9663\"\n  password_hash: " + hash),
			wantErr: "refusing a non-loopback listen address",
		},
		{
			name:    "arbitrary hostname fails closed",
			yaml:    withWeb("web:\n  listen: certs.internal:9663\n  password_hash: " + hash),
			wantErr: "refusing a non-loopback listen address",
		},
		{
			name: "non-loopback with tls and auth accepted",
			yaml: withWeb("web:\n  listen: 0.0.0.0:9663\n  password_hash: " + hash +
				"\n  tls: {cert: /etc/certfleet/ui.pem, key: /etc/certfleet/ui.key}"),
			check: func(t *testing.T, c *Config) {
				if !c.Web.TLSEnabled() {
					t.Error("TLSEnabled must be true")
				}
			},
		},
		{
			name: "ipv6 loopback accepted without tls",
			yaml: withWeb("web:\n  listen: \"[::1]:9663\"\n  password_hash: " + hash),
		},
		{
			name:    "tls with missing key rejected",
			yaml:    withWeb("web:\n  password_hash: " + hash + "\n  tls: {cert: /etc/ui.pem}"),
			wantErr: "requires both cert and key",
		},
		{
			name:    "listen without port rejected",
			yaml:    withWeb("web:\n  listen: 127.0.0.1\n  password_hash: " + hash),
			wantErr: "must be host:port",
		},
		{
			name: "idle exceeding max rejected",
			yaml: withWeb("web:\n  password_hash: " + hash +
				"\n  session_idle: 24h\n  session_max: 1h"),
			wantErr: "session_idle must not exceed session_max",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TEST_CF_TOKEN", "x")
			cfg, err := parse("certfleet.yaml", []byte(tt.yaml), nil)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, cfg)
			}
		})
	}
}

func TestLoadWithDropins(t *testing.T) {
	t.Setenv("TEST_CF_TOKEN", "x")
	dir := t.TempDir()
	main := filepath.Join(dir, "certfleet.yaml")
	if err := os.WriteFile(main, []byte(minimalConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, DropinDir), 0o755); err != nil {
		t.Fatal(err)
	}
	dropin := `
certificates:
  - name: mail
    ca: le
    domains: [mail.example.com]
    challenge: {type: http-01}
    deploy:
      - connector: local
        files: {fullchain: /tmp/mail.pem, key: /tmp/mail.key}
`
	if err := os.WriteFile(filepath.Join(dir, DropinDir, "mail.yaml"), []byte(dropin), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(main)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Certificates) != 2 {
		t.Fatalf("got %d certificates, want 2 (main + dropin)", len(cfg.Certificates))
	}
	if _, ok := cfg.Certificate("mail"); !ok {
		t.Errorf("dropin certificate %q not loaded", "mail")
	}
}

func TestEnvValue(t *testing.T) {
	t.Setenv("TEST_SECRET", "value")
	tests := []struct {
		ref     string
		want    string
		wantErr bool
	}{
		{"env:TEST_SECRET", "value", false},
		{"env:TEST_UNSET_VAR", "", true},
		{"plaintext", "", true},
		{"env:", "", true},
		{"env:1BAD", "", true},
	}
	for _, tt := range tests {
		got, err := EnvValue(tt.ref)
		if (err != nil) != tt.wantErr {
			t.Errorf("EnvValue(%q) error = %v, wantErr %v", tt.ref, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("EnvValue(%q) = %q, want %q", tt.ref, got, tt.want)
		}
	}
}
