// Package config loads and validates the certfleet YAML configuration.
// Secrets are never stored in parsed structs: the config holds env:NAME
// references, validated for presence at load time and resolved by callers
// via EnvValue when the secret is actually needed.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

const (
	DefaultPath          = "/etc/certfleet/certfleet.yaml"
	DefaultState         = "/var/lib/certfleet/state.db"
	DefaultFraction      = 1.0 / 3.0
	DefaultJitter        = 8 * time.Hour
	DefaultCheckInterval = time.Hour
	DropinDir            = "certs.d"

	DefaultWebListen     = "127.0.0.1:9663"
	DefaultSessionIdle   = 30 * time.Minute
	DefaultSessionMax    = 12 * time.Hour
	DefaultRenewCooldown = 10 * time.Minute
)

type Config struct {
	State        string        `yaml:"state"`
	ACME         []CA          `yaml:"acme"`
	DNS          []DNSProvider `yaml:"dns"`
	Renewal      Renewal       `yaml:"renewal"`
	Web          *Web          `yaml:"web"`
	Certificates []Certificate `yaml:"certificates"`
}

// Web enables the built-in UI when present. The password hash is PHC
// argon2id output from `certfleet hash-password`; a hash is not secret
// material, so it is exempt from the env-ref rule.
type Web struct {
	Listen        string   `yaml:"listen"`
	PasswordHash  string   `yaml:"password_hash"`
	TLS           *WebTLS  `yaml:"tls"`
	SessionIdle   Duration `yaml:"session_idle"`
	SessionMax    Duration `yaml:"session_max"`
	RenewCooldown Duration `yaml:"renew_cooldown"`
}

type WebTLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

func (w *Web) TLSEnabled() bool { return w.TLS != nil }

type CA struct {
	Name      string `yaml:"name"`
	Directory string `yaml:"directory"`
	Email     string `yaml:"email"`
	EAB       *EAB   `yaml:"eab"`
}

// EAB holds env: references to External Account Binding credentials,
// never the credentials themselves.
type EAB struct {
	Kid  string `yaml:"kid"`
	HMAC string `yaml:"hmac"`
}

type DNSProvider struct {
	Name     string `yaml:"name"`
	Provider string `yaml:"provider"`
	// Credentials maps lego environment variable names to env: references.
	Credentials map[string]string `yaml:"credentials"`
}

type Renewal struct {
	Fraction      float64  `yaml:"fraction"`
	Jitter        Duration `yaml:"jitter"`
	CheckInterval Duration `yaml:"check_interval"`
}

type Certificate struct {
	Name      string    `yaml:"name"`
	CA        string    `yaml:"ca"`
	Domains   []string  `yaml:"domains"`
	KeyType   string    `yaml:"key_type"`
	Challenge Challenge `yaml:"challenge"`
	Deploy    []Target  `yaml:"deploy"`
}

type Challenge struct {
	Type   string `yaml:"type"`
	DNS    string `yaml:"dns"`
	Listen string `yaml:"listen"`
}

// Target keeps the raw YAML subtree so each connector can decode its own
// configuration fields without core knowing about them.
type Target struct {
	Connector string
	Name      string
	Verify    Verify
	Raw       []byte

	// Label is a stable identifier for logs and the audit trail:
	// Name if set, otherwise "<connector>[<index>]". Set during Load.
	Label string
}

func (t *Target) UnmarshalYAML(b []byte) error {
	var head struct {
		Connector string `yaml:"connector"`
		Name      string `yaml:"name"`
		Verify    Verify `yaml:"verify"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil {
		return err
	}
	t.Connector = head.Connector
	t.Name = head.Name
	t.Verify = head.Verify
	t.Raw = append([]byte(nil), b...)
	return nil
}

// Verify configures the post-deploy TLS probe. An empty Address disables
// the probe for that target.
type Verify struct {
	Address    string   `yaml:"address"`
	ServerName string   `yaml:"server_name"`
	Window     Duration `yaml:"window"`
	Interval   Duration `yaml:"interval"`
}

type Duration time.Duration

func (d *Duration) UnmarshalYAML(b []byte) error {
	var s string
	if err := yaml.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("expected a duration string like \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) Std() time.Duration { return time.Duration(d) }

var envRefPattern = regexp.MustCompile(`^env:([A-Za-z_][A-Za-z0-9_]*)$`)

// certNamePattern keeps certificate names safe for use as drop-in file
// names and URL path segments.
var certNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// EnvValue resolves an env:NAME reference to the variable's value.
func EnvValue(ref string) (string, error) {
	m := envRefPattern.FindStringSubmatch(ref)
	if m == nil {
		return "", fmt.Errorf("%q is not an env:NAME reference; plaintext secrets are not allowed in the config", ref)
	}
	v, ok := os.LookupEnv(m[1])
	if !ok {
		return "", fmt.Errorf("environment variable %s is not set", m[1])
	}
	return v, nil
}

var validKeyTypes = map[string]bool{
	"ec256": true, "ec384": true,
	"rsa2048": true, "rsa3072": true, "rsa4096": true,
}

// Load reads the main config file plus any certs.d/*.yaml drop-ins next to
// it, applies defaults, and validates the result including the presence of
// all referenced environment variables.
func Load(path string) (*Config, error) {
	main, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var dropins []dropin
	dir := filepath.Join(filepath.Dir(path), DropinDir)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		dropins = append(dropins, dropin{name: filepath.Join(DropinDir, n), data: data})
	}
	return parse(path, main, dropins)
}

type dropin struct {
	name string
	data []byte
}

func parse(path string, main []byte, dropins []dropin) (*Config, error) {
	var cfg Config
	if err := yaml.UnmarshalWithOptions(main, &cfg, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, d := range dropins {
		var extra struct {
			Certificates []Certificate `yaml:"certificates"`
		}
		if err := yaml.UnmarshalWithOptions(d.data, &extra, yaml.Strict()); err != nil {
			return nil, fmt.Errorf("%s: %w", d.name, err)
		}
		cfg.Certificates = append(cfg.Certificates, extra.Certificates...)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.State == "" {
		c.State = DefaultState
	}
	if c.Web != nil {
		if c.Web.Listen == "" {
			c.Web.Listen = DefaultWebListen
		}
		if c.Web.SessionIdle == 0 {
			c.Web.SessionIdle = Duration(DefaultSessionIdle)
		}
		if c.Web.SessionMax == 0 {
			c.Web.SessionMax = Duration(DefaultSessionMax)
		}
		if c.Web.RenewCooldown == 0 {
			c.Web.RenewCooldown = Duration(DefaultRenewCooldown)
		}
	}
	if c.Renewal.Fraction == 0 {
		c.Renewal.Fraction = DefaultFraction
	}
	if c.Renewal.Jitter == 0 {
		c.Renewal.Jitter = Duration(DefaultJitter)
	}
	if c.Renewal.CheckInterval == 0 {
		c.Renewal.CheckInterval = Duration(DefaultCheckInterval)
	}
	for i := range c.Certificates {
		cert := &c.Certificates[i]
		if cert.KeyType == "" {
			cert.KeyType = "ec256"
		}
		cert.KeyType = strings.ToLower(cert.KeyType)
		for j := range cert.Deploy {
			t := &cert.Deploy[j]
			if t.Name != "" {
				t.Label = t.Name
			} else {
				t.Label = fmt.Sprintf("%s[%d]", t.Connector, j)
			}
		}
	}
}

func (c *Config) validate() error {
	var problems []string
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	cas := map[string]bool{}
	for i, ca := range c.ACME {
		switch {
		case ca.Name == "":
			add("acme[%d]: name is required", i)
		case cas[ca.Name]:
			add("acme[%d]: duplicate CA name %q", i, ca.Name)
		default:
			cas[ca.Name] = true
		}
		if ca.Directory == "" {
			add("acme %q: directory is required", ca.Name)
		}
		if ca.Email == "" {
			add("acme %q: email is required", ca.Name)
		}
		if ca.EAB != nil {
			if _, err := EnvValue(ca.EAB.Kid); err != nil {
				add("acme %q: eab.kid: %v", ca.Name, err)
			}
			if _, err := EnvValue(ca.EAB.HMAC); err != nil {
				add("acme %q: eab.hmac: %v", ca.Name, err)
			}
		}
	}

	dnsProviders := map[string]bool{}
	for i, d := range c.DNS {
		switch {
		case d.Name == "":
			add("dns[%d]: name is required", i)
		case dnsProviders[d.Name]:
			add("dns[%d]: duplicate provider name %q", i, d.Name)
		default:
			dnsProviders[d.Name] = true
		}
		if d.Provider == "" {
			add("dns %q: provider (lego provider code) is required", d.Name)
		}
		for envVar, ref := range d.Credentials {
			if _, err := EnvValue(ref); err != nil {
				add("dns %q: credentials.%s: %v", d.Name, envVar, err)
			}
		}
	}

	if c.Renewal.Fraction <= 0 || c.Renewal.Fraction >= 1 {
		add("renewal.fraction must be between 0 and 1 exclusive, got %v", c.Renewal.Fraction)
	}
	if c.Renewal.Jitter.Std() < 0 {
		add("renewal.jitter must not be negative")
	}
	if c.Renewal.CheckInterval.Std() < time.Minute {
		add("renewal.check_interval must be at least 1m")
	}

	if c.Web != nil {
		if c.Web.PasswordHash == "" {
			add("web: password_hash is required (generate one with: certfleet hash-password); the UI never runs unauthenticated, loopback included")
		} else if !strings.HasPrefix(c.Web.PasswordHash, "$argon2id$") {
			add("web: password_hash must be argon2id PHC output from: certfleet hash-password")
		}
		host, _, err := net.SplitHostPort(c.Web.Listen)
		if err != nil {
			add("web: listen %q must be host:port", c.Web.Listen)
		} else if !loopbackHost(host) && c.Web.TLS == nil {
			add("web: refusing a non-loopback listen address (%s) without TLS; configure web.tls cert and key (bootstrap with: certfleet web-cert) or bind to 127.0.0.1", c.Web.Listen)
		}
		if c.Web.TLS != nil && (c.Web.TLS.Cert == "" || c.Web.TLS.Key == "") {
			add("web: tls requires both cert and key paths")
		}
		if c.Web.SessionIdle.Std() <= 0 || c.Web.SessionMax.Std() <= 0 {
			add("web: session_idle and session_max must be positive")
		} else if c.Web.SessionIdle.Std() > c.Web.SessionMax.Std() {
			add("web: session_idle must not exceed session_max")
		}
		if c.Web.RenewCooldown.Std() < 0 {
			add("web: renew_cooldown must not be negative")
		}
	}

	certNames := map[string]bool{}
	for i, cert := range c.Certificates {
		name := cert.Name
		switch {
		case name == "":
			add("certificates[%d]: name is required", i)
			name = fmt.Sprintf("certificates[%d]", i)
		case !certNamePattern.MatchString(cert.Name):
			add("certificates[%d]: name %q must contain only letters, digits, dot, underscore, hyphen", i, cert.Name)
		case certNames[cert.Name]:
			add("certificates[%d]: duplicate certificate name %q", i, cert.Name)
		default:
			certNames[cert.Name] = true
		}
		if cert.CA == "" {
			add("certificate %q: ca is required", name)
		} else if !cas[cert.CA] {
			add("certificate %q: ca %q is not defined under acme", name, cert.CA)
		}
		if len(cert.Domains) == 0 {
			add("certificate %q: at least one domain is required", name)
		}
		seen := map[string]bool{}
		for _, d := range cert.Domains {
			if seen[d] {
				add("certificate %q: duplicate domain %q", name, d)
			}
			seen[d] = true
		}
		if !validKeyTypes[cert.KeyType] {
			add("certificate %q: key_type %q is not one of ec256, ec384, rsa2048, rsa3072, rsa4096", name, cert.KeyType)
		}
		switch cert.Challenge.Type {
		case "dns-01":
			if cert.Challenge.DNS == "" {
				add("certificate %q: challenge.dns is required for dns-01", name)
			} else if !dnsProviders[cert.Challenge.DNS] {
				add("certificate %q: challenge.dns %q is not defined under dns", name, cert.Challenge.DNS)
			}
		case "http-01":
		case "":
			add("certificate %q: challenge.type is required (dns-01 or http-01)", name)
		default:
			add("certificate %q: challenge.type %q is not supported (dns-01 or http-01)", name, cert.Challenge.Type)
		}
		targetLabels := map[string]bool{}
		for j, t := range cert.Deploy {
			if t.Connector == "" {
				add("certificate %q: deploy[%d]: connector is required", name, j)
			}
			if targetLabels[t.Label] {
				add("certificate %q: deploy[%d]: duplicate target name %q", name, j, t.Label)
			}
			targetLabels[t.Label] = true
			if t.Verify.Address != "" && !strings.Contains(t.Verify.Address, ":") {
				add("certificate %q: deploy target %q: verify.address must be host:port", name, t.Label)
			}
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid configuration:\n  - %s", strings.Join(problems, "\n  - "))
	}
	return nil
}

func (c *Config) CA(name string) (*CA, bool) {
	for i := range c.ACME {
		if c.ACME[i].Name == name {
			return &c.ACME[i], true
		}
	}
	return nil, false
}

func (c *Config) DNSProvider(name string) (*DNSProvider, bool) {
	for i := range c.DNS {
		if c.DNS[i].Name == name {
			return &c.DNS[i], true
		}
	}
	return nil, false
}

func (c *Config) Certificate(name string) (*Certificate, bool) {
	for i := range c.Certificates {
		if c.Certificates[i].Name == name {
			return &c.Certificates[i], true
		}
	}
	return nil, false
}

// LockPath is the flock file guarding against concurrent certfleet runs
// against the same state database.
func (c *Config) LockPath() string {
	return c.State + ".lock"
}

// loopbackHost reports whether a listen host is definitely loopback.
// Anything unresolvable at validation time (arbitrary hostnames, empty
// host = all interfaces) counts as non-loopback: fail closed.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
