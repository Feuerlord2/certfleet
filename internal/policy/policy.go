// Package policy decides when certificates should be renewed. It is
// deliberately free of I/O and clock access: callers pass in times and a
// random source, so every decision is table-testable.
//
// ARI (RFC 9773) takes precedence when the CA provides it; otherwise
// renewal happens when a configurable fraction of the certificate's
// lifetime remains, minus jitter so fleets do not renew in lockstep.
package policy

import (
	"math/rand/v2"
	"time"
)

// DefaultARIRecheck is used when the CA does not send a Retry-After on
// renewalInfo responses.
const DefaultARIRecheck = 6 * time.Hour

// Window is an ARI suggested renewal window.
type Window struct {
	Start time.Time
	End   time.Time
}

// FallbackRenewAt computes the renewal time without ARI: the moment when
// `fraction` of the certificate's lifetime remains, pulled earlier by a
// uniform random jitter in [0, maxJitter). The result is persisted by the
// caller so the choice is stable across restarts. It never falls before
// notBefore.
func FallbackRenewAt(notBefore, notAfter time.Time, fraction float64, maxJitter time.Duration, rnd *rand.Rand) time.Time {
	lifetime := notAfter.Sub(notBefore)
	at := notAfter.Add(-time.Duration(float64(lifetime) * fraction))
	if maxJitter > 0 {
		at = at.Add(-time.Duration(rnd.Int64N(int64(maxJitter))))
	}
	if at.Before(notBefore) {
		return notBefore
	}
	return at
}

// RenewAtFromWindow picks a uniform random instant inside the ARI
// suggested window, per the RFC 9773 recommended algorithm. A window
// entirely in the past yields a past instant, which callers treat as
// "renew immediately" - that is how CAs signal urgent replacement.
func RenewAtFromWindow(w Window, rnd *rand.Rand) time.Time {
	span := w.End.Sub(w.Start)
	if span <= 0 {
		return w.Start
	}
	return w.Start.Add(time.Duration(rnd.Int64N(int64(span))))
}

// ReconcileARI returns the renewal time to use after an ARI poll. A
// previously chosen time is kept while it still lies inside the window,
// so daemon restarts and re-polls do not reshuffle the schedule; the time
// is re-rolled only when the CA moves the window away from it.
func ReconcileARI(stored *time.Time, w Window, rnd *rand.Rand) time.Time {
	if stored != nil && !stored.Before(w.Start) && stored.Before(orEqualEnd(w)) {
		return *stored
	}
	return RenewAtFromWindow(w, rnd)
}

func orEqualEnd(w Window) time.Time {
	if w.End.After(w.Start) {
		return w.End
	}
	return w.Start.Add(time.Nanosecond)
}

// Due reports whether a renewal scheduled for renewAt should run now.
func Due(now, renewAt time.Time) bool {
	return !now.Before(renewAt)
}

// NextARICheck computes when to poll renewalInfo again, honoring the
// server's Retry-After when present.
func NextARICheck(now time.Time, retryAfter time.Duration) time.Time {
	if retryAfter <= 0 {
		retryAfter = DefaultARIRecheck
	}
	return now.Add(retryAfter)
}
