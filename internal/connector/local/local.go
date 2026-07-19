// Package local deploys certificate material to paths on the local
// filesystem and runs a reload command. It covers nginx, HAProxy, and
// anything else that reads PEM files from disk.
package local

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/verify"
)

const defaultReloadTimeout = time.Minute

func init() {
	connector.Register("local", New)
}

type targetConfig struct {
	Connector     string            `yaml:"connector"`
	Name          string            `yaml:"name"`
	Files         map[string]string `yaml:"files"`
	CertMode      string            `yaml:"cert_mode"`
	KeyMode       string            `yaml:"key_mode"`
	Reload        string            `yaml:"reload"`
	ReloadTimeout config.Duration   `yaml:"reload_timeout"`
	Verify        config.Verify     `yaml:"verify"`
}

type Local struct {
	cfg      targetConfig
	certMode os.FileMode
	keyMode  os.FileMode
}

func New(targetCfg []byte) (connector.Connector, error) {
	var cfg targetConfig
	if err := yaml.UnmarshalWithOptions(targetCfg, &cfg, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("local connector config: %w", err)
	}
	if err := connector.ValidateFileRoles(cfg.Files); err != nil {
		return nil, fmt.Errorf("local connector: %w", err)
	}
	certMode, err := connector.ParseMode(cfg.CertMode, 0o644)
	if err != nil {
		return nil, fmt.Errorf("local connector: cert_mode: %w", err)
	}
	keyMode, err := connector.ParseMode(cfg.KeyMode, 0o600)
	if err != nil {
		return nil, fmt.Errorf("local connector: key_mode: %w", err)
	}
	if cfg.ReloadTimeout == 0 {
		cfg.ReloadTimeout = config.Duration(defaultReloadTimeout)
	}
	return &Local{cfg: cfg, certMode: certMode, keyMode: keyMode}, nil
}

func (l *Local) Name() string { return "local" }

// Deploy writes the configured files atomically and runs the reload
// command. If every file already has the desired content, both the writes
// and the reload are skipped so repeated runs are no-ops.
func (l *Local) Deploy(ctx context.Context, m connector.Material) error {
	files := connector.PlanFiles(l.cfg.Files, m, l.certMode, l.keyMode)

	current := true
	for _, f := range files {
		existing, err := os.ReadFile(f.Path)
		if err != nil || !bytes.Equal(existing, f.Content) {
			current = false
			break
		}
	}
	if current {
		for _, f := range files {
			if fi, err := os.Stat(f.Path); err == nil && fi.Mode().Perm() != f.Mode.Perm() {
				if err := os.Chmod(f.Path, f.Mode); err != nil {
					return fmt.Errorf("fixing mode of %s: %w", f.Path, err)
				}
			}
		}
		return nil
	}

	for _, f := range files {
		if err := writeAtomic(f.Path, f.Content, f.Mode); err != nil {
			return err
		}
	}
	return l.reload(ctx)
}

func writeAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// CreateTemp creates the file 0600, so content is never world-readable
	// before the final mode is applied.
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (l *Local) reload(ctx context.Context) error {
	if l.cfg.Reload == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, l.cfg.ReloadTimeout.Std())
	defer cancel()
	// Running the operator's configured reload command is the connector's
	// purpose; the config file is trusted operator input.
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", l.cfg.Reload) // #nosec G204 -- operator-configured command
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("reload command failed: %w: %s", err, tail(out, 512))
	}
	return nil
}

func tail(b []byte, n int) []byte {
	if len(b) <= n {
		return bytes.TrimSpace(b)
	}
	return bytes.TrimSpace(b[len(b)-n:])
}

func (l *Local) Verify(ctx context.Context, m connector.Material) error {
	if l.cfg.Verify.Address == "" {
		return nil
	}
	return verify.Probe(ctx, verify.ParamsFor(l.cfg.Verify, m.Leaf), m.Leaf)
}
