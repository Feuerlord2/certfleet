//go:build e2e

// End-to-end test against Pebble. Run via: make e2e
// (or: docker compose -f test/e2e/docker-compose.yaml up -d, then
// go test -tags e2e ./test/e2e/)
package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/feuerlord2/certfleet/internal/config"
	_ "github.com/feuerlord2/certfleet/internal/connector/local"
	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/store"
)

func pebbleURL() string {
	if u := os.Getenv("PEBBLE_DIR_URL"); u != "" {
		return u
	}
	return "https://localhost:14000/dir"
}

func waitForPebble(t *testing.T, dirURL, caPath string) {
	t.Helper()
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("cannot parse pebble.minica.pem")
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := client.Get(dirURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pebble not reachable at %s (start it with: make e2e-up): last error: %v", dirURL, err)
		}
		time.Sleep(time.Second)
	}
}

func TestIssueRenewDeployAgainstPebble(t *testing.T) {
	caPath, err := filepath.Abs("pebble.minica.pem")
	if err != nil {
		t.Fatal(err)
	}
	// lego trusts pebble's test CA for the ACME API endpoint via this env
	// var; never install that CA into a system trust store.
	t.Setenv("LEGO_CA_CERTIFICATES", caPath)
	waitForPebble(t, pebbleURL(), caPath)

	dir := t.TempDir()
	deployDir := filepath.Join(dir, "deploy")
	cfgPath := filepath.Join(dir, "certfleet.yaml")
	cfgYAML := fmt.Sprintf(`
state: %[1]s/state.db
acme:
  - name: pebble
    directory: %[2]s
    email: e2e@example.com
certificates:
  - name: e2e
    ca: pebble
    domains: [e2e.example.com]
    key_type: ec256
    challenge: {type: http-01, listen: "127.0.0.1:0"}
    deploy:
      - connector: local
        name: files
        files: {fullchain: %[3]s/full.pem, key: %[3]s/key.pem}
        reload: "true"
`, dir, pebbleURL(), deployDir)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	eng := engine.New(cfg, st, log)
	ctx := context.Background()

	if err := eng.Issue(ctx, nil); err != nil {
		t.Fatalf("issue: %v", err)
	}

	if _, err := st.GetAccount("pebble"); err != nil {
		t.Fatalf("account not persisted: %v", err)
	}
	rec, err := st.GetCertificate("e2e")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Issued() {
		t.Fatal("certificate not stored after issue")
	}
	if rec.RenewAt == nil {
		t.Fatal("renewal not scheduled after issue")
	}
	t.Logf("issued serial=%s notAfter=%s renewAt=%s ariWindow=%v..%v",
		rec.Serial, rec.NotAfter, rec.RenewAt, rec.ARIWindowStart, rec.ARIWindowEnd)

	deployed, err := os.ReadFile(filepath.Join(deployDir, "full.pem"))
	if err != nil {
		t.Fatalf("deployed fullchain missing: %v", err)
	}
	wantFull := append(append([]byte{}, rec.CertPEM...), rec.ChainPEM...)
	if string(deployed) != string(wantFull) {
		t.Error("deployed fullchain does not match stored certificate")
	}
	keyInfo, err := os.Stat(filepath.Join(deployDir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("deployed key mode = %o, want 0600", keyInfo.Mode().Perm())
	}

	ren, err := st.LatestRenewal("e2e")
	if err != nil {
		t.Fatal(err)
	}
	if !ren.Success || ren.Trigger != "initial" {
		t.Errorf("initial renewal record = %+v", ren)
	}

	// Force the schedule into the past; the next pass must renew with a
	// fresh key and serial and converge the deployment.
	if err := st.SetRenewAt("e2e", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := eng.RunPass(ctx); err != nil {
		t.Fatalf("renew pass: %v", err)
	}

	rec2, err := st.GetCertificate("e2e")
	if err != nil {
		t.Fatal(err)
	}
	if rec2.Serial == rec.Serial {
		t.Fatal("renewal did not produce a new certificate")
	}
	if string(rec2.KeyPEM) == string(rec.KeyPEM) {
		t.Error("renewal must generate a fresh private key")
	}
	ren2, _ := st.LatestRenewal("e2e")
	if !ren2.Success || ren2.OldSerial != rec.Serial || ren2.NewSerial != rec2.Serial {
		t.Errorf("renewal record = %+v", ren2)
	}
	if !strings.Contains(ren2.Trigger, "due") && !strings.Contains(ren2.Trigger, "ari") {
		t.Errorf("trigger = %q, want due or ari", ren2.Trigger)
	}

	deployed2, err := os.ReadFile(filepath.Join(deployDir, "full.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(deployed2) == string(deployed) {
		t.Error("deployment was not refreshed after renewal")
	}

	// A further pass with nothing due is a no-op.
	if err := eng.RunPass(ctx); err != nil {
		t.Fatalf("idempotent pass: %v", err)
	}
	rec3, _ := st.GetCertificate("e2e")
	if rec3.Serial != rec2.Serial {
		t.Error("idempotent pass must not reissue")
	}

	rows, err := eng.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !rows[0].Healthy() {
		t.Errorf("status after convergence: %+v", rows)
	}
}
