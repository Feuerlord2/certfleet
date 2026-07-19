// Package engine orchestrates the certfleet pipeline: issue -> store ->
// deploy -> verify, the renewal decision per tick, and the daemon loop.
package engine

import (
	"context"
	crand "crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/go-acme/lego/v4/certificate"

	"github.com/feuerlord2/certfleet/internal/acmeclient"
	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/policy"
	"github.com/feuerlord2/certfleet/internal/store"
)

// opTimeout bounds one certificate operation (order + deploy + verify).
// DNS propagation waits dominate; lego's own defaults stay well inside.
const opTimeout = 15 * time.Minute

// noARIRecheck is how long to wait before asking a CA that does not
// advertise ARI whether it has started to.
const noARIRecheck = 24 * time.Hour

// ariErrorRecheck schedules the next ARI poll after a transient error.
const ariErrorRecheck = time.Hour

// ACME is the slice of acmeclient.Client the engine depends on,
// extracted so tests can substitute a fake CA.
type ACME interface {
	SetupDNS01(prov *config.DNSProvider) error
	SetupHTTP01(listen string) error
	Obtain(domains []string, keyType, replacesCertID string) (*acmeclient.Issued, error)
	RenewalInfo(leaf *x509.Certificate) (*certificate.RenewalInfoResponse, error)
}

type Engine struct {
	cfg  *config.Config
	st   *store.Store
	log  *slog.Logger
	rnd  *rand.Rand
	now  func() time.Time
	acme func(ca *config.CA) (ACME, error)

	clients map[string]ACME
}

type Option func(*Engine)

func WithClock(now func() time.Time) Option { return func(e *Engine) { e.now = now } }
func WithRand(r *rand.Rand) Option          { return func(e *Engine) { e.rnd = r } }
func WithACMEFactory(f func(ca *config.CA) (ACME, error)) Option {
	return func(e *Engine) { e.acme = f }
}

func New(cfg *config.Config, st *store.Store, log *slog.Logger, opts ...Option) *Engine {
	var seed [16]byte
	crand.Read(seed[:])
	e := &Engine{
		cfg: cfg,
		st:  st,
		log: log,
		// Scheduling jitter, not security randomness; seeded from
		// crypto/rand and injectable for table tests.
		rnd: rand.New(rand.NewPCG( // #nosec G404 -- non-cryptographic jitter
			binary.LittleEndian.Uint64(seed[:8]),
			binary.LittleEndian.Uint64(seed[8:]))),
		now:     time.Now,
		clients: map[string]ACME{},
	}
	e.acme = func(ca *config.CA) (ACME, error) { return acmeclient.New(ca, st, log) }
	for _, o := range opts {
		o(e)
	}
	return e
}

func (e *Engine) acmeFor(caName string) (ACME, error) {
	if c, ok := e.clients[caName]; ok {
		return c, nil
	}
	ca, ok := e.cfg.CA(caName)
	if !ok {
		return nil, fmt.Errorf("CA %q is not configured", caName)
	}
	c, err := e.acme(ca)
	if err != nil {
		return nil, err
	}
	e.clients[caName] = c
	return c, nil
}

// RunPass processes every configured certificate once: issue what is
// missing, renew what is due, converge deployments. It is the body of a
// daemon tick and of the renew subcommand. The context is only consulted
// between certificates, so an in-flight operation always completes
// (bounded by opTimeout).
func (e *Engine) RunPass(ctx context.Context) error {
	var errs []error
	for i := range e.cfg.Certificates {
		if ctx.Err() != nil {
			e.log.Info("stopping pass, shutdown requested")
			break
		}
		cc := &e.cfg.Certificates[i]
		opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
		if err := e.processCert(opCtx, cc); err != nil {
			e.log.Error("certificate processing failed", "cert", cc.Name, "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", cc.Name, err))
		}
		cancel()
	}
	return errors.Join(errs...)
}

// Issue obtains certificates that are configured but not issued yet and
// converges their deployments. With names empty, all certificates are
// processed.
func (e *Engine) Issue(ctx context.Context, names []string) error {
	certs, err := e.selectCerts(names)
	if err != nil {
		return err
	}
	var errs []error
	for _, cc := range certs {
		opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
		err := e.issueMissingOrConverge(opCtx, cc)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cc.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) issueMissingOrConverge(ctx context.Context, cc *config.Certificate) error {
	if err := e.st.EnsureCertificate(cc.Name, cc.CA, cc.Domains, cc.KeyType); err != nil {
		return err
	}
	rec, err := e.st.GetCertificate(cc.Name)
	if err != nil {
		return err
	}
	if !rec.Issued() {
		return e.issue(ctx, cc, rec, "initial")
	}
	e.log.Info("certificate already issued", "cert", cc.Name, "serial", rec.Serial, "not_after", rec.NotAfter)
	mat, err := connector.NewMaterial(rec.CertPEM, rec.ChainPEM, rec.KeyPEM)
	if err != nil {
		return err
	}
	return e.deployTargets(ctx, cc, mat, nil, false)
}

// Deploy pushes the stored certificate to its targets, without contacting
// the CA. Connectors skip targets whose files are already current.
func (e *Engine) Deploy(ctx context.Context, names []string) error {
	certs, err := e.selectCerts(names)
	if err != nil {
		return err
	}
	var errs []error
	for _, cc := range certs {
		rec, err := e.st.GetCertificate(cc.Name)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !rec.Issued()) {
			errs = append(errs, fmt.Errorf("%s: not issued yet, run issue first", cc.Name))
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cc.Name, err))
			continue
		}
		mat, err := connector.NewMaterial(rec.CertPEM, rec.ChainPEM, rec.KeyPEM)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cc.Name, err))
			continue
		}
		opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
		err = e.deployTargets(opCtx, cc, mat, nil, true)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", cc.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) selectCerts(names []string) ([]*config.Certificate, error) {
	if len(names) == 0 {
		out := make([]*config.Certificate, len(e.cfg.Certificates))
		for i := range e.cfg.Certificates {
			out[i] = &e.cfg.Certificates[i]
		}
		return out, nil
	}
	var out []*config.Certificate
	for _, n := range names {
		cc, ok := e.cfg.Certificate(n)
		if !ok {
			return nil, fmt.Errorf("certificate %q is not configured", n)
		}
		out = append(out, cc)
	}
	return out, nil
}

// processCert is one daemon-tick step for one certificate.
func (e *Engine) processCert(ctx context.Context, cc *config.Certificate) error {
	if err := e.st.EnsureCertificate(cc.Name, cc.CA, cc.Domains, cc.KeyType); err != nil {
		return err
	}
	rec, err := e.st.GetCertificate(cc.Name)
	if err != nil {
		return err
	}

	if !rec.Issued() {
		return e.issue(ctx, cc, rec, "initial")
	}

	mat, err := connector.NewMaterial(rec.CertPEM, rec.ChainPEM, rec.KeyPEM)
	if err != nil {
		return fmt.Errorf("stored certificate is corrupt: %w", err)
	}

	rec = e.refreshSchedule(cc, rec, mat.Leaf)

	if rec.RenewAt != nil && policy.Due(e.now(), *rec.RenewAt) {
		trigger := "due"
		if rec.ARIWindowStart != nil {
			trigger = "ari"
		}
		return e.issue(ctx, cc, rec, trigger)
	}

	// Not due: converge deployments that failed or drifted.
	return e.deployTargets(ctx, cc, mat, nil, false)
}

// refreshSchedule polls ARI when a poll is due and makes sure renew_at is
// set. ARI problems never block renewal: they degrade to the fallback
// fraction-of-lifetime policy.
func (e *Engine) refreshSchedule(cc *config.Certificate, rec *store.Certificate, leaf *x509.Certificate) *store.Certificate {
	now := e.now()

	if rec.ARINextCheck == nil || !now.Before(*rec.ARINextCheck) {
		client, err := e.acmeFor(cc.CA)
		if err != nil {
			e.log.Warn("ARI check skipped", "cert", cc.Name, "err", err)
		} else {
			ri, err := client.RenewalInfo(leaf)
			switch {
			case err == nil:
				w := policy.Window{Start: ri.SuggestedWindow.Start, End: ri.SuggestedWindow.End}
				renewAt := policy.ReconcileARI(rec.RenewAt, w, e.rnd)
				next := policy.NextARICheck(now, ri.RetryAfter)
				if err := e.st.SetARI(cc.Name, &w.Start, &w.End, next, &renewAt); err != nil {
					e.log.Error("persisting ARI schedule failed", "cert", cc.Name, "err", err)
				} else {
					rec.ARIWindowStart, rec.ARIWindowEnd = &w.Start, &w.End
					rec.ARINextCheck, rec.RenewAt = &next, &renewAt
					e.log.Debug("ARI window", "cert", cc.Name,
						"window_start", w.Start, "window_end", w.End, "renew_at", renewAt)
				}
			case errors.Is(err, acmeclient.ErrNoARI):
				next := now.Add(noARIRecheck)
				if err := e.st.SetARI(cc.Name, nil, nil, next, rec.RenewAt); err == nil {
					rec.ARIWindowStart, rec.ARIWindowEnd = nil, nil
					rec.ARINextCheck = &next
				}
			default:
				e.log.Warn("ARI check failed, using fallback policy", "cert", cc.Name, "err", err)
				next := now.Add(ariErrorRecheck)
				if err := e.st.SetARI(cc.Name, rec.ARIWindowStart, rec.ARIWindowEnd, next, rec.RenewAt); err == nil {
					rec.ARINextCheck = &next
				}
			}
		}
	}

	if rec.RenewAt == nil {
		renewAt := policy.FallbackRenewAt(rec.NotBefore, rec.NotAfter,
			e.cfg.Renewal.Fraction, e.cfg.Renewal.Jitter.Std(), e.rnd)
		if err := e.st.SetRenewAt(cc.Name, renewAt); err != nil {
			e.log.Error("persisting renewal schedule failed", "cert", cc.Name, "err", err)
		} else {
			rec.RenewAt = &renewAt
			e.log.Info("renewal scheduled", "cert", cc.Name, "renew_at", renewAt)
		}
	}
	return rec
}

// issue runs a full order + deploy pipeline and records it.
func (e *Engine) issue(ctx context.Context, cc *config.Certificate, rec *store.Certificate, trigger string) error {
	client, err := e.acmeFor(cc.CA)
	if err != nil {
		return err
	}
	switch cc.Challenge.Type {
	case "dns-01":
		prov, ok := e.cfg.DNSProvider(cc.Challenge.DNS)
		if !ok {
			return fmt.Errorf("dns provider %q is not configured", cc.Challenge.DNS)
		}
		if err := client.SetupDNS01(prov); err != nil {
			return err
		}
	case "http-01":
		if err := client.SetupHTTP01(cc.Challenge.Listen); err != nil {
			return err
		}
	}

	replaces := ""
	if rec.Issued() {
		if oldLeaf, err := parseLeaf(rec.CertPEM); err == nil {
			if id, err := acmeclient.ARICertID(oldLeaf); err == nil {
				replaces = id
			}
		}
	}

	renewalID, err := e.st.StartRenewal(cc.Name, trigger, rec.Serial)
	if err != nil {
		return err
	}
	e.log.Info("ordering certificate", "cert", cc.Name, "trigger", trigger,
		"domains", cc.Domains, "ca", cc.CA, "replaces", replaces != "")

	issued, err := client.Obtain(cc.Domains, cc.KeyType, replaces)
	if err != nil {
		if ferr := e.st.FinishRenewal(renewalID, false, err.Error(), "", nil); ferr != nil {
			e.log.Error("recording failed renewal failed", "cert", cc.Name, "err", ferr)
		}
		return fmt.Errorf("obtaining certificate: %w", err)
	}
	if err := e.st.SaveIssued(cc.Name, issued.CertPEM, issued.ChainPEM, issued.KeyPEM,
		issued.Serial, issued.NotBefore, issued.NotAfter); err != nil {
		return fmt.Errorf("persisting issued certificate: %w", err)
	}
	if err := e.st.FinishRenewal(renewalID, true, "", issued.Serial, &issued.NotAfter); err != nil {
		e.log.Error("recording renewal failed", "cert", cc.Name, "err", err)
	}
	e.log.Info("certificate issued", "cert", cc.Name, "serial", issued.Serial,
		"not_after", issued.NotAfter)

	// Seed the renewal schedule for the fresh certificate right away.
	if rec, err := e.st.GetCertificate(cc.Name); err == nil {
		e.refreshSchedule(cc, rec, issued.Leaf)
	}

	mat := connector.Material{
		CertPEM:  issued.CertPEM,
		ChainPEM: issued.ChainPEM,
		KeyPEM:   issued.KeyPEM,
		Leaf:     issued.Leaf,
	}
	return e.deployTargets(ctx, cc, mat, &renewalID, false)
}

func parseLeaf(certPEM []byte) (*x509.Certificate, error) {
	m, err := connector.NewMaterial(certPEM, nil, nil)
	if err != nil {
		return nil, err
	}
	return m.Leaf, nil
}

// deployTargets converges every deploy target of a certificate. Unless
// force is set, targets whose latest recorded deployment matches the
// current certificate are skipped.
func (e *Engine) deployTargets(ctx context.Context, cc *config.Certificate, mat connector.Material, renewalID *int64, force bool) error {
	var errs []error
	for i := range cc.Deploy {
		t := &cc.Deploy[i]
		if !force && e.targetCurrent(cc.Name, t, mat) {
			continue
		}
		if err := e.deployOne(ctx, cc, t, mat, renewalID); err != nil {
			errs = append(errs, fmt.Errorf("target %s: %w", t.Label, err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) targetCurrent(certName string, t *config.Target, mat connector.Material) bool {
	d, err := e.st.LatestDeployment(certName, t.Label)
	if err != nil {
		return false
	}
	if !d.Success || d.LeafSHA256 != mat.LeafSHA256() {
		return false
	}
	if t.Verify.Address != "" && !d.Verified {
		return false
	}
	return true
}

func (e *Engine) deployOne(ctx context.Context, cc *config.Certificate, t *config.Target, mat connector.Material, renewalID *int64) error {
	dep := &store.Deployment{
		RenewalID:  renewalID,
		CertName:   cc.Name,
		Target:     t.Label,
		Connector:  t.Connector,
		StartedAt:  e.now(),
		LeafSHA256: mat.LeafSHA256(),
	}
	var opErr error

	conn, err := connector.New(t.Connector, t.Raw)
	if err != nil {
		opErr = err
	} else {
		e.log.Info("deploying", "cert", cc.Name, "target", t.Label, "connector", t.Connector)
		if err := conn.Deploy(ctx, mat); err != nil {
			opErr = err
		} else {
			dep.Success = true
			if t.Verify.Address != "" {
				if verr := conn.Verify(ctx, mat); verr != nil {
					dep.VerifyError = verr.Error()
					opErr = fmt.Errorf("verification: %w", verr)
					e.log.Error("post-deploy verification failed", "cert", cc.Name,
						"target", t.Label, "err", verr)
				} else {
					dep.Verified = true
					e.log.Info("deployment verified", "cert", cc.Name, "target", t.Label,
						"address", t.Verify.Address)
				}
			}
		}
	}
	if opErr != nil && !dep.Success {
		dep.Error = opErr.Error()
	}
	now := e.now()
	dep.FinishedAt = &now
	if err := e.st.RecordDeployment(dep); err != nil {
		e.log.Error("recording deployment failed", "cert", cc.Name, "target", t.Label, "err", err)
	}
	return opErr
}

// ForceRenew obtains a new certificate immediately, regardless of
// schedule, and converges its deployments. It backs the web UI's
// "renew now"; the audit trail records the trigger as manual.
func (e *Engine) ForceRenew(ctx context.Context, name string) error {
	cc, ok := e.cfg.Certificate(name)
	if !ok {
		return fmt.Errorf("%q: %w", name, ErrUnknownCertificate)
	}
	if err := e.st.EnsureCertificate(cc.Name, cc.CA, cc.Domains, cc.KeyType); err != nil {
		return err
	}
	rec, err := e.st.GetCertificate(cc.Name)
	if err != nil {
		return err
	}
	trigger := "manual"
	if !rec.Issued() {
		trigger = "initial"
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), opTimeout)
	defer cancel()
	return e.issue(opCtx, cc, rec, trigger)
}
