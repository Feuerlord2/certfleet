package engine_test

import (
	"errors"
	"testing"
	"time"

	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/store"
)

// actUntilAccepted retries an action while the runner slot is still held
// by a previous async operation (the deploy phase runs after the renewal
// row is finished).
func actUntilAccepted(t *testing.T, act func() error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := act()
		if err == nil {
			return
		}
		if !errors.Is(err, engine.ErrBusy) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitForRenewal polls until a finished renewal with the wanted trigger
// exists, or fails the test.
func waitForRenewal(t *testing.T, st *store.Store, cert, trigger string) *store.Renewal {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r, err := st.LatestRenewal(cert)
		if err == nil && r.Trigger == trigger && r.FinishedAt != nil {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no finished %q renewal for %q", trigger, cert)
	return nil
}

func TestRunnerRenewNow(t *testing.T) {
	f := newFixture(t, false)
	r := engine.NewRunner(f.eng, 10*time.Minute)

	if err := r.RenewNow("web"); err != nil {
		t.Fatal(err)
	}
	// The certificate was never issued, so the first manual trigger is an
	// initial issuance in the audit trail.
	ren := waitForRenewal(t, f.st, "web", "initial")
	if !ren.Success {
		t.Errorf("renewal = %+v", ren)
	}

	t.Run("cooldown blocks immediate retrigger", func(t *testing.T) {
		err := r.RenewNow("web")
		var ce *engine.CooldownError
		if !errors.As(err, &ce) {
			t.Fatalf("err = %v, want CooldownError", err)
		}
		if ce.Remaining <= 0 || ce.Remaining > 10*time.Minute {
			t.Errorf("remaining = %v", ce.Remaining)
		}
	})

	t.Run("cooldown expires with the clock", func(t *testing.T) {
		f.clock.Advance(11 * time.Minute)
		actUntilAccepted(t, func() error { return r.RenewNow("web") })
		ren := waitForRenewal(t, f.st, "web", "manual")
		if !ren.Success || ren.OldSerial == "" || ren.OldSerial == ren.NewSerial {
			t.Errorf("manual renewal = %+v", ren)
		}
	})
}

func TestRunnerBusy(t *testing.T) {
	f := newFixture(t, false)
	r := engine.NewRunner(f.eng, 0)

	block := make(chan struct{})
	f.acme.mu.Lock()
	f.acme.block = block
	f.acme.mu.Unlock()

	if err := r.RenewNow("web"); err != nil {
		t.Fatal(err)
	}
	// The first operation is parked inside Obtain; both action kinds must
	// report busy rather than queue.
	if err := r.RenewNow("web"); !errors.Is(err, engine.ErrBusy) {
		t.Errorf("concurrent RenewNow = %v, want ErrBusy", err)
	}
	if err := r.Redeploy("web"); !errors.Is(err, engine.ErrBusy) {
		t.Errorf("concurrent Redeploy = %v, want ErrBusy", err)
	}

	close(block)
	f.acme.mu.Lock()
	f.acme.block = nil
	f.acme.mu.Unlock()
	waitForRenewal(t, f.st, "web", "initial")
}

func TestRunnerRedeploy(t *testing.T) {
	f := newFixture(t, false)
	r := engine.NewRunner(f.eng, 0)

	if err := r.RenewNow("web"); err != nil {
		t.Fatal(err)
	}
	waitForRenewal(t, f.st, "web", "initial")
	before := f.target.deployCount()

	actUntilAccepted(t, func() error { return r.Redeploy("web") })
	deadline := time.Now().Add(5 * time.Second)
	for f.target.deployCount() == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.target.deployCount() != before+1 {
		t.Errorf("deploys = %d, want %d", f.target.deployCount(), before+1)
	}
}

func TestRunnerUnknownCertificate(t *testing.T) {
	f := newFixture(t, false)
	r := engine.NewRunner(f.eng, 0)
	if err := r.RenewNow("nosuch"); !errors.Is(err, engine.ErrUnknownCertificate) {
		t.Errorf("RenewNow(nosuch) = %v", err)
	}
	if err := r.Redeploy("nosuch"); !errors.Is(err, engine.ErrUnknownCertificate) {
		t.Errorf("Redeploy(nosuch) = %v", err)
	}
}
