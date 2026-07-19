package verify

import (
	"crypto/x509"
	"time"

	"github.com/feuerlord2/certfleet/internal/config"
)

const (
	DefaultWindow   = 30 * time.Second
	DefaultInterval = 3 * time.Second
)

// ParamsFor turns a target's verify config into probe parameters, applying
// defaults: 30s retry window, 3s between attempts, and SNI from the leaf's
// first DNS name when server_name is not set.
func ParamsFor(v config.Verify, leaf *x509.Certificate) Params {
	p := Params{
		Address:    v.Address,
		ServerName: v.ServerName,
		Window:     v.Window.Std(),
		Interval:   v.Interval.Std(),
	}
	if p.Window <= 0 {
		p.Window = DefaultWindow
	}
	if p.Interval <= 0 {
		p.Interval = DefaultInterval
	}
	if p.ServerName == "" && leaf != nil && len(leaf.DNSNames) > 0 {
		p.ServerName = leaf.DNSNames[0]
	}
	return p
}
