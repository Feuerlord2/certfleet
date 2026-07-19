package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrBusy is returned when an operation is already running; web actions
// are rejected rather than queued.
var ErrBusy = errors.New("another operation is in progress")

// ErrUnknownCertificate is returned for names not present in the config.
var ErrUnknownCertificate = errors.New("certificate is not configured")

// CooldownError rejects a manual renewal that arrives before the
// per-certificate cooldown has elapsed.
type CooldownError struct {
	Remaining time.Duration
}

func (e *CooldownError) Error() string {
	return fmt.Sprintf("manual renewal is on cooldown for another %s", e.Remaining.Round(time.Second))
}

// Runner serializes all engine operations inside the daemon: ticker
// passes and web-triggered actions share one slot, mirroring in-process
// what the flock guarantees across processes. Web actions run
// asynchronously; their outcome lands in the audit trail.
type Runner struct {
	eng      *Engine
	cooldown time.Duration

	slot chan struct{} // capacity 1: holding a token = operation running
	wg   sync.WaitGroup

	mu         sync.Mutex
	lastManual map[string]time.Time
}

func NewRunner(eng *Engine, renewCooldown time.Duration) *Runner {
	return &Runner{
		eng:        eng,
		cooldown:   renewCooldown,
		slot:       make(chan struct{}, 1),
		lastManual: map[string]time.Time{},
	}
}

// Daemon runs the renewal loop until ctx is canceled, then waits for an
// in-flight web action before returning so shutdown stays graceful.
func (r *Runner) Daemon(ctx context.Context) error {
	interval := r.eng.cfg.Renewal.CheckInterval.Std()
	r.eng.log.Info("daemon started", "check_interval", interval,
		"certificates", len(r.eng.cfg.Certificates))
	r.pass(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.wg.Wait()
			r.eng.log.Info("daemon stopped")
			return nil
		case <-ticker.C:
			r.pass(ctx)
		}
	}
}

func (r *Runner) pass(ctx context.Context) {
	r.slot <- struct{}{}
	defer func() { <-r.slot }()
	if err := r.eng.RunPass(ctx); err != nil {
		r.eng.log.Error("pass finished with errors", "err", err)
	}
}

// RenewNow asynchronously forces a renewal. The cooldown timestamp is
// recorded at enqueue time - a failed attempt still consumes the
// cooldown, deliberately, because its purpose is to cap CA traffic; the
// regular daemon tick retries failures anyway.
func (r *Runner) RenewNow(name string) error {
	if _, ok := r.eng.cfg.Certificate(name); !ok {
		return fmt.Errorf("%q: %w", name, ErrUnknownCertificate)
	}
	r.mu.Lock()
	if last, ok := r.lastManual[name]; ok {
		if rem := r.cooldown - r.eng.now().Sub(last); rem > 0 {
			r.mu.Unlock()
			return &CooldownError{Remaining: rem}
		}
	}
	r.mu.Unlock()

	select {
	case r.slot <- struct{}{}:
	default:
		return ErrBusy
	}
	r.mu.Lock()
	r.lastManual[name] = r.eng.now()
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.slot }()
		r.eng.log.Info("manual renewal triggered", "cert", name)
		if err := r.eng.ForceRenew(context.Background(), name); err != nil {
			r.eng.log.Error("manual renewal failed", "cert", name, "err", err)
		}
	}()
	return nil
}

// Redeploy asynchronously pushes the stored certificate to its targets.
// No cooldown: it never contacts the CA, and connectors skip current
// targets anyway.
func (r *Runner) Redeploy(name string) error {
	if _, ok := r.eng.cfg.Certificate(name); !ok {
		return fmt.Errorf("%q: %w", name, ErrUnknownCertificate)
	}
	select {
	case r.slot <- struct{}{}:
	default:
		return ErrBusy
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.slot }()
		r.eng.log.Info("manual redeploy triggered", "cert", name)
		if err := r.eng.Deploy(context.Background(), []string{name}); err != nil {
			r.eng.log.Error("manual redeploy failed", "cert", name, "err", err)
		}
	}()
	return nil
}
