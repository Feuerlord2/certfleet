package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/testkit"
)

func testMaterial(t *testing.T, domains ...string) connector.Material {
	t.Helper()
	certPEM, keyPEM, _ := testkit.SelfSigned(t, domains...)
	m, err := connector.NewMaterial(certPEM, []byte("-----BEGIN CERTIFICATE-----\nfakechain\n-----END CERTIFICATE-----\n"), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func reloadCounter(t *testing.T, dir string) (reloadCmd, markerPath string) {
	marker := filepath.Join(dir, "reloads")
	return fmt.Sprintf("echo reloaded >> %s", marker), marker
}

func countReloads(t *testing.T, marker string) int {
	t.Helper()
	data, err := os.ReadFile(marker)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(data), "reloaded")
}

func TestDeployWritesFilesAndReloads(t *testing.T) {
	dir := t.TempDir()
	reload, marker := reloadCounter(t, dir)
	cfg := fmt.Sprintf(`
connector: local
files:
  cert: %[1]s/certs/leaf.pem
  chain: %[1]s/certs/chain.pem
  fullchain: %[1]s/certs/full.pem
  key: %[1]s/certs/key.pem
  bundle: %[1]s/certs/bundle.pem
reload: "%[2]s"
`, dir, reload)
	c, err := New([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	m := testMaterial(t, "example.com")

	if err := c.Deploy(context.Background(), m); err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		file    string
		content []byte
		mode    os.FileMode
	}{
		{"leaf.pem", m.CertPEM, 0o644},
		{"chain.pem", m.ChainPEM, 0o644},
		{"full.pem", m.FullChainPEM(), 0o644},
		{"key.pem", m.KeyPEM, 0o600},
		{"bundle.pem", append(m.FullChainPEM(), m.KeyPEM...), 0o600},
	}
	for _, want := range checks {
		path := filepath.Join(dir, "certs", want.file)
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", want.file, err)
		}
		if string(got) != string(want.content) {
			t.Errorf("%s content mismatch", want.file)
		}
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != want.mode {
			t.Errorf("%s mode = %o, want %o", want.file, fi.Mode().Perm(), want.mode)
		}
	}
	if n := countReloads(t, marker); n != 1 {
		t.Errorf("reload ran %d times, want 1", n)
	}

	t.Run("second deploy is a no-op", func(t *testing.T) {
		if err := c.Deploy(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		if n := countReloads(t, marker); n != 1 {
			t.Errorf("reload ran %d times after idempotent redeploy, want still 1", n)
		}
	})

	t.Run("changed material redeploys and reloads", func(t *testing.T) {
		m2 := testMaterial(t, "example.com")
		if err := c.Deploy(context.Background(), m2); err != nil {
			t.Fatal(err)
		}
		if n := countReloads(t, marker); n != 2 {
			t.Errorf("reload ran %d times after material change, want 2", n)
		}
		got, _ := os.ReadFile(filepath.Join(dir, "certs", "leaf.pem"))
		if string(got) != string(m2.CertPEM) {
			t.Error("leaf.pem was not updated")
		}
	})

	t.Run("mode drift is fixed without reload", func(t *testing.T) {
		m2 := testMaterial(t, "example.com")
		if err := c.Deploy(context.Background(), m2); err != nil {
			t.Fatal(err)
		}
		before := countReloads(t, marker)
		keyPath := filepath.Join(dir, "certs", "key.pem")
		os.Chmod(keyPath, 0o644)
		if err := c.Deploy(context.Background(), m2); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(keyPath)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("key mode = %o, want 0600 restored", fi.Mode().Perm())
		}
		if n := countReloads(t, marker); n != before {
			t.Error("mode fix must not trigger a reload")
		}
	})
}

func TestDeployReloadFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf(`
connector: local
files: {fullchain: %[1]s/full.pem, key: %[1]s/key.pem}
reload: "echo boom >&2; exit 3"
`, dir)
	c, err := New([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	err = c.Deploy(context.Background(), testMaterial(t, "example.com"))
	if err == nil {
		t.Fatal("expected reload failure")
	}
	if !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "exit status 3") {
		t.Errorf("error should carry command output and status: %v", err)
	}
}

func TestDeployCustomModes(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf(`
connector: local
files: {fullchain: %[1]s/full.pem, key: %[1]s/key.pem}
cert_mode: "0640"
key_mode: "0640"
`, dir)
	c, err := New([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Deploy(context.Background(), testMaterial(t, "example.com")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"full.pem", "key.pem"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Errorf("%s mode = %o, want 0640", f, fi.Mode().Perm())
		}
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     string
		wantErr string
	}{
		{"no files", "connector: local", "at least one"},
		{"unknown role", "connector: local\nfiles: {leaf: /tmp/x.pem}", `unknown files key "leaf"`},
		{"relative path", "connector: local\nfiles: {key: certs/key.pem}", "not an absolute path"},
		{"bad mode", "connector: local\nfiles: {key: /tmp/k.pem}\nkey_mode: rw-", "not an octal mode"},
		{"unknown field", "connector: local\nfiles: {key: /tmp/k.pem}\nreload_cmd: x", "unknown field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New([]byte(tt.cfg))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("New() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	certPEM, keyPEM, _ := testkit.SelfSigned(t, "example.com")
	m, err := connector.NewMaterial(certPEM, nil, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	addr := testkit.TLSServer(t, certPEM, keyPEM)

	dir := t.TempDir()
	cfg := fmt.Sprintf(`
connector: local
files: {fullchain: %[1]s/full.pem, key: %[1]s/key.pem}
verify: {address: "%[2]s", window: 2s, interval: 100ms}
`, dir, addr)
	c, err := New([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(context.Background(), m); err != nil {
		t.Errorf("Verify against matching server: %v", err)
	}

	other := testMaterial(t, "example.com")
	start := time.Now()
	if err := c.Verify(context.Background(), other); err == nil {
		t.Error("Verify must fail when the served cert differs")
	} else if time.Since(start) < time.Second {
		t.Error("Verify must retry for the configured window")
	}
}

func TestVerifySkippedWithoutAddress(t *testing.T) {
	dir := t.TempDir()
	cfg := fmt.Sprintf("connector: local\nfiles: {key: %s/k.pem}", dir)
	c, err := New([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(context.Background(), testMaterial(t, "example.com")); err != nil {
		t.Errorf("Verify with no address must be a no-op, got %v", err)
	}
}
