package engine_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/goccy/go-yaml"

	"github.com/feuerlord2/certfleet/internal/acmeclient"
	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/store"
	"github.com/feuerlord2/certfleet/internal/testkit"
)

var t0 = time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeACME struct {
	t        *testing.T
	clock    *fakeClock
	validity time.Duration

	mu        sync.Mutex
	obtained  int
	replaces  []string
	riCalls   int
	ri        *certificate.RenewalInfoResponse
	riErr     error
	obtainErr error
	block     chan struct{} // when set, Obtain waits until it is closed
}

func (f *fakeACME) SetupDNS01(*config.DNSProvider) error { return nil }
func (f *fakeACME) SetupHTTP01(string) error             { return nil }

func (f *fakeACME) Obtain(domains []string, keyType, replacesCertID string) (*acmeclient.Issued, error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.obtainErr != nil {
		return nil, f.obtainErr
	}
	f.obtained++
	f.replaces = append(f.replaces, replacesCertID)
	nb := f.clock.Now()
	certPEM, keyPEM, leaf := testkit.SelfSignedValidity(f.t, nb, nb.Add(f.validity), domains...)
	return &acmeclient.Issued{
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		Leaf:      leaf,
		Serial:    fmt.Sprintf("%x", leaf.SerialNumber),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

func (f *fakeACME) RenewalInfo(leaf *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.riCalls++
	if f.riErr != nil {
		return nil, f.riErr
	}
	if f.ri == nil {
		return nil, acmeclient.ErrNoARI
	}
	return f.ri, nil
}

func ariResponse(start, end time.Time, retryAfter time.Duration) *certificate.RenewalInfoResponse {
	return &certificate.RenewalInfoResponse{
		RenewalInfoResponse: legoacme.RenewalInfoResponse{
			SuggestedWindow: legoacme.Window{Start: start, End: end},
		},
		RetryAfter: retryAfter,
	}
}

type fakeTargetState struct {
	mu         sync.Mutex
	deploys    int
	verifies   int
	failDeploy bool
	failVerify bool
}

func (s *fakeTargetState) deployCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deploys
}

func (s *fakeTargetState) setFail(deploy, verify bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failDeploy, s.failVerify = deploy, verify
}

var (
	fakeTargetsMu sync.Mutex
	fakeTargets   = map[string]*fakeTargetState{}
)

func newFakeTarget(t *testing.T) (id string, st *fakeTargetState) {
	id = t.Name()
	st = &fakeTargetState{}
	fakeTargetsMu.Lock()
	fakeTargets[id] = st
	fakeTargetsMu.Unlock()
	t.Cleanup(func() {
		fakeTargetsMu.Lock()
		delete(fakeTargets, id)
		fakeTargetsMu.Unlock()
	})
	return id, st
}

type fakeConn struct{ id string }

func (f *fakeConn) Name() string { return "test" }

// discardTarget absorbs calls from async runner operations that outlive
// their test (cleanup removes the real state while a deploy is in
// flight); the owning test has already made its assertions by then.
var discardTarget = &fakeTargetState{}

func (f *fakeConn) state() *fakeTargetState {
	fakeTargetsMu.Lock()
	defer fakeTargetsMu.Unlock()
	if st, ok := fakeTargets[f.id]; ok {
		return st
	}
	return discardTarget
}

func (f *fakeConn) Deploy(context.Context, connector.Material) error {
	s := f.state()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deploys++
	if s.failDeploy {
		return errors.New("deploy boom")
	}
	return nil
}

func (f *fakeConn) Verify(context.Context, connector.Material) error {
	s := f.state()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verifies++
	if s.failVerify {
		return errors.New("verify boom")
	}
	return nil
}

func init() {
	connector.Register("test", func(raw []byte) (connector.Connector, error) {
		var c struct {
			ID string `yaml:"id"`
		}
		if err := yaml.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		return &fakeConn{id: c.ID}, nil
	})
}

type fixture struct {
	eng    *engine.Engine
	st     *store.Store
	acme   *fakeACME
	clock  *fakeClock
	target *fakeTargetState
}

// newFixture builds an engine over a real store with one certificate,
// one fake CA, and one fake deploy target.
func newFixture(t *testing.T, withVerify bool) *fixture {
	t.Helper()
	clock := &fakeClock{t: t0}
	acme := &fakeACME{t: t, clock: clock, validity: 47 * 24 * time.Hour}
	targetID, targetState := newFakeTarget(t)

	tgt := config.Target{
		Connector: "test",
		Label:     "t1",
		Raw:       []byte("connector: test\nid: " + targetID + "\n"),
	}
	if withVerify {
		tgt.Verify = config.Verify{Address: "127.0.0.1:443"}
	}
	cfg := &config.Config{
		State: filepath.Join(t.TempDir(), "state.db"),
		ACME:  []config.CA{{Name: "ca", Directory: "https://ca.example/dir", Email: "ops@example.com"}},
		Renewal: config.Renewal{
			Fraction:      1.0 / 3.0,
			Jitter:        0,
			CheckInterval: config.Duration(time.Hour),
		},
		Certificates: []config.Certificate{{
			Name:      "web",
			CA:        "ca",
			Domains:   []string{"example.com"},
			KeyType:   "ec256",
			Challenge: config.Challenge{Type: "http-01"},
			Deploy:    []config.Target{tgt},
		}},
	}

	st, err := store.Open(cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	eng := engine.New(cfg, st,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		engine.WithClock(clock.Now),
		engine.WithRand(rand.New(rand.NewPCG(1, 1))),
		engine.WithACMEFactory(func(*config.CA) (engine.ACME, error) { return acme, nil }),
	)
	return &fixture{eng: eng, st: st, acme: acme, clock: clock, target: targetState}
}

func TestInitialIssuanceAndIdempotentTicks(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 1 {
		t.Fatalf("obtained = %d, want 1", f.acme.obtained)
	}
	if f.acme.replaces[0] != "" {
		t.Errorf("initial issuance must not carry replaces, got %q", f.acme.replaces[0])
	}

	rec, err := f.st.GetCertificate("web")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Issued() {
		t.Fatal("certificate not stored")
	}
	if rec.RenewAt == nil {
		t.Fatal("renew_at not scheduled after issuance")
	}
	// No ARI, no jitter: renew_at is exactly notAfter - lifetime/3.
	wantRenew := rec.NotAfter.Add(-time.Duration(float64(47*24*time.Hour) / 3))
	if !rec.RenewAt.Equal(wantRenew) {
		t.Errorf("renew_at = %v, want %v", rec.RenewAt, wantRenew)
	}

	ren, err := f.st.LatestRenewal("web")
	if err != nil {
		t.Fatal(err)
	}
	if !ren.Success || ren.Trigger != "initial" {
		t.Errorf("renewal record = %+v", ren)
	}
	dep, err := f.st.LatestDeployment("web", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !dep.Success || dep.RenewalID == nil {
		t.Errorf("deployment record = %+v", dep)
	}
	if f.target.deployCount() != 1 {
		t.Fatalf("deploys = %d, want 1", f.target.deployCount())
	}

	// Second tick: nothing due, nothing drifted -> no CA call, no deploy.
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 1 || f.target.deployCount() != 1 {
		t.Errorf("tick was not idempotent: obtained=%d deploys=%d", f.acme.obtained, f.target.deployCount())
	}
}

func TestRenewalWhenDue(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(32 * 24 * time.Hour) // past notAfter - 47d/3 ~ day 31.3

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 2 {
		t.Fatalf("obtained = %d, want 2 after due renewal", f.acme.obtained)
	}
	if f.acme.replaces[1] == "" {
		t.Error("renewal must carry the RFC 9773 replaces cert ID")
	}
	ren, _ := f.st.LatestRenewal("web")
	if ren.Trigger != "due" || !ren.Success {
		t.Errorf("renewal = %+v, want successful due renewal", ren)
	}
	if ren.OldSerial == ren.NewSerial {
		t.Error("renewal must record distinct old and new serials")
	}
	if f.target.deployCount() != 2 {
		t.Errorf("deploys = %d, want 2 (new material)", f.target.deployCount())
	}
}

func TestARIWindowSchedulesAndRenews(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	winStart := t0.Add(10 * 24 * time.Hour)
	winEnd := t0.Add(11 * 24 * time.Hour)
	f.acme.ri = ariResponse(winStart, winEnd, 6*time.Hour)

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	rec, _ := f.st.GetCertificate("web")
	if rec.ARIWindowStart == nil || !rec.ARIWindowStart.Equal(winStart) {
		t.Fatalf("ARI window not persisted: %+v", rec)
	}
	if rec.RenewAt.Before(winStart) || !rec.RenewAt.Before(winEnd) {
		t.Fatalf("renew_at %v outside ARI window [%v, %v)", rec.RenewAt, winStart, winEnd)
	}
	firstRenewAt := *rec.RenewAt

	// Re-poll before Retry-After: no new ARI call, schedule unchanged.
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	calls := f.acme.riCalls
	rec, _ = f.st.GetCertificate("web")
	if !rec.RenewAt.Equal(firstRenewAt) {
		t.Errorf("renew_at reshuffled between ticks: %v != %v", rec.RenewAt, firstRenewAt)
	}

	// After Retry-After the window is re-polled; unchanged window keeps
	// the chosen time.
	f.clock.Advance(7 * time.Hour)
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.riCalls <= calls {
		t.Error("ARI must be re-polled after Retry-After")
	}
	rec, _ = f.st.GetCertificate("web")
	if !rec.RenewAt.Equal(firstRenewAt) {
		t.Errorf("unchanged window must keep renew_at: %v != %v", rec.RenewAt, firstRenewAt)
	}

	// Jump past the chosen time: renewal runs with trigger ari.
	f.clock.Advance(11 * 24 * time.Hour)
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 2 {
		t.Fatalf("obtained = %d, want 2", f.acme.obtained)
	}
	ren, _ := f.st.LatestRenewal("web")
	if ren.Trigger != "ari" {
		t.Errorf("trigger = %q, want ari", ren.Trigger)
	}
}

func TestARIPastWindowRenewsImmediately(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	// CA signals urgent replacement: window entirely in the past.
	f.acme.ri = ariResponse(t0.Add(-48*time.Hour), t0.Add(-24*time.Hour), 0)
	f.clock.Advance(25 * time.Hour) // past the ErrNoARI recheck backoff

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 2 {
		t.Fatalf("obtained = %d, want immediate renewal on past window", f.acme.obtained)
	}
}

func TestARIErrorFallsBackToFraction(t *testing.T) {
	f := newFixture(t, false)
	f.acme.riErr = errors.New("ari endpoint on fire")
	ctx := context.Background()

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	rec, _ := f.st.GetCertificate("web")
	if rec.RenewAt == nil {
		t.Fatal("fallback renew_at must be set when ARI errors")
	}
	wantRenew := rec.NotAfter.Add(-time.Duration(float64(47*24*time.Hour) / 3))
	if !rec.RenewAt.Equal(wantRenew) {
		t.Errorf("renew_at = %v, want fallback %v", rec.RenewAt, wantRenew)
	}
	if rec.ARIWindowStart != nil {
		t.Error("no window must be recorded on ARI error")
	}
}

func TestFailedDeployIsRetriedNextTickWithoutReissue(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	f.target.setFail(true, false)
	if err := f.eng.RunPass(ctx); err == nil {
		t.Fatal("pass with failing deploy must report an error")
	}
	dep, err := f.st.LatestDeployment("web", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if dep.Success || !strings.Contains(dep.Error, "deploy boom") {
		t.Errorf("deployment record = %+v", dep)
	}

	f.target.setFail(false, false)
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	if f.acme.obtained != 1 {
		t.Errorf("obtained = %d; deploy retry must not reissue", f.acme.obtained)
	}
	if f.target.deployCount() != 2 {
		t.Errorf("deploys = %d, want retry on next tick", f.target.deployCount())
	}
	dep, _ = f.st.LatestDeployment("web", "t1")
	if !dep.Success {
		t.Error("retried deployment must be recorded as success")
	}
}

func TestVerifyFailureRecordedAndRetried(t *testing.T) {
	f := newFixture(t, true)
	ctx := context.Background()

	f.target.setFail(false, true)
	if err := f.eng.RunPass(ctx); err == nil {
		t.Fatal("pass with failing verification must report an error")
	}
	dep, err := f.st.LatestDeployment("web", "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !dep.Success || dep.Verified || !strings.Contains(dep.VerifyError, "verify boom") {
		t.Errorf("deployment record = %+v", dep)
	}

	f.target.setFail(false, false)
	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	dep, _ = f.st.LatestDeployment("web", "t1")
	if !dep.Verified {
		t.Error("re-verified deployment must be recorded")
	}
	if f.acme.obtained != 1 {
		t.Errorf("obtained = %d; verify retry must not reissue", f.acme.obtained)
	}
}

func TestDeployCommandForcesConnectorRun(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	if err := f.eng.Deploy(ctx, []string{"web"}); err == nil {
		t.Fatal("deploy before issuance must fail")
	}
	if err := f.eng.Issue(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.eng.Deploy(ctx, []string{"web"}); err != nil {
		t.Fatal(err)
	}
	if f.target.deployCount() != 2 {
		t.Errorf("deploys = %d; explicit deploy must run the connector even when current", f.target.deployCount())
	}

	if err := f.eng.Deploy(ctx, []string{"nosuch"}); err == nil {
		t.Error("deploy of unknown certificate must fail")
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t, false)
	ctx := context.Background()

	rows, err := f.eng.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Healthy() {
		t.Fatalf("unissued certificate must be unhealthy: %+v", rows)
	}

	if err := f.eng.RunPass(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err = f.eng.Status()
	if err != nil {
		t.Fatal(err)
	}
	row := rows[0]
	if !row.Healthy() {
		t.Errorf("healthy certificate reported problems: %v", row.Problems)
	}
	if !row.Issued || row.RenewAt == nil || len(row.Targets) != 1 || !row.Targets[0].Current {
		t.Errorf("status row = %+v", row)
	}

	// Expired certificate becomes unhealthy.
	f.clock.Advance(48 * 24 * time.Hour)
	f.acme.obtainErr = errors.New("CA down")
	_ = f.eng.RunPass(ctx)
	rows, _ = f.eng.Status()
	if rows[0].Healthy() {
		t.Error("expired certificate with failing renewal must be unhealthy")
	}
}
