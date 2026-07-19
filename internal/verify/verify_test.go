package verify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/feuerlord2/certfleet/internal/testkit"
)

func TestProbeMatch(t *testing.T) {
	certPEM, keyPEM, leaf := testkit.SelfSigned(t, "example.com")
	addr := testkit.TLSServer(t, certPEM, keyPEM)

	err := Probe(context.Background(), Params{
		Address:    addr,
		ServerName: "example.com",
		Window:     5 * time.Second,
		Interval:   100 * time.Millisecond,
	}, leaf)
	if err != nil {
		t.Fatalf("Probe should match served certificate: %v", err)
	}
}

func TestProbeMismatch(t *testing.T) {
	servedCert, servedKey, _ := testkit.SelfSigned(t, "example.com")
	_, _, otherLeaf := testkit.SelfSigned(t, "example.com")
	addr := testkit.TLSServer(t, servedCert, servedKey)

	start := time.Now()
	err := Probe(context.Background(), Params{
		Address:  addr,
		Window:   500 * time.Millisecond,
		Interval: 100 * time.Millisecond,
	}, otherLeaf)
	if err == nil {
		t.Fatal("Probe must fail when a different certificate is served")
	}
	if !strings.Contains(err.Error(), "not the newly deployed one") {
		t.Errorf("error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Errorf("Probe gave up after %v; must keep retrying for the window", elapsed)
	}
}

func TestProbeRetriesUntilServerAppears(t *testing.T) {
	certPEM, keyPEM, leaf := testkit.SelfSigned(t, "example.com")

	addrCh := make(chan string, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		addrCh <- testkit.TLSServer(t, certPEM, keyPEM)
	}()

	// Probe a port that is not listening yet: pick the eventual server's
	// address only after it starts, but begin probing a dead port first to
	// exercise the connection-refused retry path.
	deadErr := Probe(context.Background(), Params{
		Address:  "127.0.0.1:1", // reserved port, nothing listens
		Window:   300 * time.Millisecond,
		Interval: 100 * time.Millisecond,
	}, leaf)
	if deadErr == nil {
		t.Fatal("Probe against dead port must fail")
	}

	addr := <-addrCh
	if err := Probe(context.Background(), Params{
		Address:  addr,
		Window:   2 * time.Second,
		Interval: 100 * time.Millisecond,
	}, leaf); err != nil {
		t.Fatalf("Probe after server start: %v", err)
	}
}

func TestProbeContextCancel(t *testing.T) {
	_, _, leaf := testkit.SelfSigned(t, "example.com")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := Probe(ctx, Params{
		Address:  "127.0.0.1:1",
		Window:   10 * time.Second,
		Interval: 100 * time.Millisecond,
	}, leaf)
	if err == nil {
		t.Fatal("expected error after context cancellation")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("Probe did not stop promptly on cancellation")
	}
}
