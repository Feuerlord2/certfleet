// Package verify implements the post-deploy check: connect to an endpoint,
// fetch the served certificate, and confirm it is the newly deployed one.
package verify

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"time"
)

type Params struct {
	Address     string        // host:port to probe
	ServerName  string        // SNI to send
	Window      time.Duration // total time to keep retrying after a reload
	Interval    time.Duration // pause between attempts
	DialTimeout time.Duration
}

// Probe connects to p.Address until the served leaf certificate matches
// wantLeaf or the retry window elapses. Reloads are not instantaneous, so a
// mismatch or connection error is retried until the window is exhausted;
// the last error is returned.
//
// The TLS handshake deliberately skips chain validation: the probe asserts
// identity (is the new certificate being served), not trust.
func Probe(ctx context.Context, p Params, wantLeaf *x509.Certificate) error {
	if p.DialTimeout == 0 {
		p.DialTimeout = 10 * time.Second
	}
	if p.Interval <= 0 {
		p.Interval = 3 * time.Second
	}
	want := sha256.Sum256(wantLeaf.Raw)
	deadline := time.Now().Add(p.Window)

	var lastErr error
	for attempt := 1; ; attempt++ {
		lastErr = attemptOnce(ctx, p, want)
		if lastErr == nil {
			return nil
		}
		if time.Now().Add(p.Interval).After(deadline) {
			return fmt.Errorf("after %d attempt(s) over %v: %w", attempt, p.Window, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.Interval):
		}
	}
}

func attemptOnce(ctx context.Context, p Params, want [sha256.Size]byte) error {
	dialer := &net.Dialer{Timeout: p.DialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", p.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(p.DialTimeout))

	// The probe asserts identity by SHA-256 fingerprint below, not chain
	// trust; targets may serve chains the local system does not trust.
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         p.ServerName,
		InsecureSkipVerify: true, // #nosec G402 -- identity checked by fingerprint
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake with %s: %w", p.Address, err)
	}
	peers := tlsConn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return fmt.Errorf("%s presented no certificate", p.Address)
	}
	got := sha256.Sum256(peers[0].Raw)
	if got != want {
		return fmt.Errorf("%s serves certificate %s (serial %s), not the newly deployed one (%s)",
			p.Address, hex.EncodeToString(got[:8]), peers[0].SerialNumber, hex.EncodeToString(want[:8]))
	}
	return nil
}
