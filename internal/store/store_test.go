package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenCreatesRestrictedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("state file mode = %o, want 0600", got)
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if got := di.Mode().Perm(); got != 0o700 {
		t.Errorf("state dir mode = %o, want 0700", got)
	}
}

func TestAccountRoundTrip(t *testing.T) {
	s := openTestStore(t)
	if _, err := s.GetAccount("le"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetAccount on empty store = %v, want ErrNotFound", err)
	}
	acct := &Account{
		Name:         "le",
		DirectoryURL: "https://example.com/dir",
		Email:        "ops@example.com",
		EABKid:       "kid1",
		KeyPEM:       []byte("-----BEGIN EC PRIVATE KEY-----..."),
		URI:          "https://example.com/acct/1",
	}
	if err := s.SaveAccount(acct); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAccount("le")
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != acct.Email || got.URI != acct.URI || string(got.KeyPEM) != string(acct.KeyPEM) {
		t.Errorf("round trip mismatch: %+v", got)
	}
}

func TestCertificateLifecycle(t *testing.T) {
	s := openTestStore(t)
	domains := []string{"example.com", "www.example.com"}
	if err := s.EnsureCertificate("web", "le", domains, "ec256"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureCertificate("web", "le", domains, "ec256"); err != nil {
		t.Fatalf("EnsureCertificate must be idempotent: %v", err)
	}

	c, err := s.GetCertificate("web")
	if err != nil {
		t.Fatal(err)
	}
	if c.Issued() {
		t.Error("new certificate row must not report Issued")
	}
	if len(c.Domains) != 2 || c.Domains[0] != "example.com" {
		t.Errorf("domains = %v", c.Domains)
	}

	nb := time.Now().UTC().Truncate(time.Second)
	na := nb.Add(47 * 24 * time.Hour)
	if err := s.SaveIssued("web", []byte("cert"), []byte("chain"), []byte("key"), "abc123", nb, na); err != nil {
		t.Fatal(err)
	}
	c, err = s.GetCertificate("web")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Issued() || c.Serial != "abc123" || !c.NotAfter.Equal(na) {
		t.Errorf("after SaveIssued: %+v", c)
	}
	if c.RenewAt != nil || c.ARINextCheck != nil {
		t.Error("SaveIssued must reset scheduling state")
	}

	renewAt := nb.Add(30 * 24 * time.Hour)
	if err := s.SetRenewAt("web", renewAt); err != nil {
		t.Fatal(err)
	}
	ws, we := nb.Add(28*24*time.Hour), nb.Add(32*24*time.Hour)
	next := nb.Add(6 * time.Hour)
	if err := s.SetARI("web", &ws, &we, next, &renewAt); err != nil {
		t.Fatal(err)
	}
	c, _ = s.GetCertificate("web")
	if c.RenewAt == nil || !c.RenewAt.Equal(renewAt) {
		t.Errorf("renew_at = %v, want %v", c.RenewAt, renewAt)
	}
	if c.ARIWindowStart == nil || !c.ARIWindowStart.Equal(ws) || c.ARINextCheck == nil || !c.ARINextCheck.Equal(next) {
		t.Errorf("ari fields not persisted: %+v", c)
	}

	if err := s.SaveIssued("web", []byte("cert2"), []byte("chain2"), []byte("key2"), "def456", na, na.Add(47*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c, _ = s.GetCertificate("web")
	if c.RenewAt != nil || c.ARIWindowStart != nil {
		t.Error("reissue must clear scheduling state from the previous certificate")
	}

	if err := s.SaveIssued("nosuch", nil, nil, nil, "", nb, na); !errors.Is(err, ErrNotFound) {
		t.Errorf("SaveIssued on unknown cert = %v, want ErrNotFound", err)
	}
}

func TestWALSidecarPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Force writes so the -wal and -shm sidecars exist; they carry the
	// same key material as the main file and must be equally restricted.
	if err := s.EnsureCertificate("web", "le", []string{"example.com"}, "ec256"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		fi, err := os.Stat(path + suffix)
		if err != nil {
			t.Fatalf("state.db%s: %v (WAL sidecars must exist after a write)", suffix, err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Errorf("state.db%s mode = %o, want 0600", suffix, got)
		}
	}
}

func TestListHistories(t *testing.T) {
	s := openTestStore(t)
	if err := s.EnsureCertificate("web", "le", []string{"example.com"}, "ec256"); err != nil {
		t.Fatal(err)
	}

	renewals, err := s.ListRenewals("web", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(renewals) != 0 {
		t.Fatalf("empty store: %d renewals", len(renewals))
	}

	for i := 0; i < 5; i++ {
		id, err := s.StartRenewal("web", "due", fmt.Sprintf("old%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishRenewal(id, i%2 == 0, "", fmt.Sprintf("new%d", i), nil); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordDeployment(&Deployment{
			RenewalID: &id, CertName: "web", Target: "t1", Connector: "test",
			StartedAt: time.Now().UTC(), Success: true,
		}); err != nil {
			t.Fatal(err)
		}
	}

	renewals, err = s.ListRenewals("web", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(renewals) != 3 {
		t.Fatalf("got %d renewals, want limit 3", len(renewals))
	}
	if renewals[0].NewSerial != "new4" || renewals[2].NewSerial != "new2" {
		t.Errorf("renewals not newest-first: %s, %s", renewals[0].NewSerial, renewals[2].NewSerial)
	}

	deps, err := s.ListDeployments("web", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(deps) != 5 {
		t.Fatalf("got %d deployments, want 5", len(deps))
	}
	if deps[0].ID < deps[4].ID {
		t.Error("deployments not newest-first")
	}
	if deps[0].RenewalID == nil {
		t.Error("renewal linkage lost")
	}

	if _, err := s.ListRenewals("nosuch", 10); err != nil {
		t.Errorf("unknown cert must list empty, not error: %v", err)
	}
}

func TestRenewalAndDeploymentHistory(t *testing.T) {
	s := openTestStore(t)
	if err := s.EnsureCertificate("web", "le", []string{"example.com"}, "ec256"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LatestRenewal("web"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LatestRenewal empty = %v, want ErrNotFound", err)
	}

	id, err := s.StartRenewal("web", "due", "oldserial")
	if err != nil {
		t.Fatal(err)
	}
	na := time.Now().UTC().Truncate(time.Second).Add(47 * 24 * time.Hour)
	if err := s.FinishRenewal(id, true, "", "newserial", &na); err != nil {
		t.Fatal(err)
	}
	r, err := s.LatestRenewal("web")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Success || r.NewSerial != "newserial" || r.Trigger != "due" || r.FinishedAt == nil {
		t.Errorf("renewal = %+v", r)
	}

	if _, err := s.LatestDeployment("web", "lb1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LatestDeployment empty = %v, want ErrNotFound", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	fin := now.Add(2 * time.Second)
	dep := &Deployment{
		RenewalID:  &id,
		CertName:   "web",
		Target:     "lb1",
		Connector:  "ssh",
		StartedAt:  now,
		FinishedAt: &fin,
		Success:    true,
		Verified:   true,
		LeafSHA256: "aa11",
	}
	if err := s.RecordDeployment(dep); err != nil {
		t.Fatal(err)
	}
	dep2 := *dep
	dep2.Success = false
	dep2.Error = "connection refused"
	dep2.Verified = false
	if err := s.RecordDeployment(&dep2); err != nil {
		t.Fatal(err)
	}
	got, err := s.LatestDeployment("web", "lb1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Error != "connection refused" {
		t.Errorf("latest deployment should be the failed second one: %+v", got)
	}
	if got.RenewalID == nil || *got.RenewalID != id {
		t.Errorf("renewal id = %v, want %d", got.RenewalID, id)
	}
}
