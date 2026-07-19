package web

import (
	"strconv"
	"strings"
	"time"

	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/store"
)

// The types in this file are the only data templates ever see. They hold
// strings, times, ints, and booleans - no byte slices, no PEM - so key
// material cannot reach a response even by future handler mistake. The
// route-walk test in server_test.go enforces this end to end.

// StatusReader is the read side of the engine.
type StatusReader interface {
	Status() ([]engine.StatusRow, error)
}

// HistoryReader is the audit-trail slice of the store.
type HistoryReader interface {
	ListRenewals(certName string, limit int) ([]*store.Renewal, error)
	ListDeployments(certName string, limit int) ([]*store.Deployment, error)
}

// Actions is the trigger side, implemented by engine.Runner.
type Actions interface {
	RenewNow(name string) error
	Redeploy(name string) error
}

type Views struct {
	status StatusReader
	hist   HistoryReader
	now    func() time.Time
}

func NewViews(status StatusReader, hist HistoryReader) *Views {
	return &Views{status: status, hist: hist, now: time.Now}
}

type certSummary struct {
	Name           string
	CA             string
	Domains        string
	Serial         string
	Expires        string
	ExpiresIn      string
	RenewAt        string
	ARIState       string
	LastRenewal    string
	TargetsCurrent int
	TargetsTotal   int
	Healthy        bool
	Problem        string
}

type dashboardView struct {
	Total       int
	HealthyN    int
	ProblemN    int
	NextRenewal string
	Certs       []certSummary
}

type targetView struct {
	Label     string
	Connector string
	Current   bool
	Verified  bool
	When      string
	Error     string
}

type renewalView struct {
	Started  string
	Trigger  string
	Success  bool
	Pending  bool
	Error    string
	Serial   string
	NotAfter string
}

type deploymentView struct {
	Started   string
	Target    string
	Connector string
	Success   bool
	Verified  bool
	Error     string
}

type certDetailView struct {
	certSummary
	DomainList     []string
	ARIWindowStart string
	ARIWindowEnd   string
	ARINextCheck   string
	Problems       []string
	Targets        []targetView
	Renewals       []renewalView
	Deployments    []deploymentView
}

const (
	renewalHistoryLimit    = 25
	deploymentHistoryLimit = 50
)

func viewTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func viewTimePtr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return viewTime(*t)
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return strconv.Itoa(int(d.Hours()/24)) + "d"
	case d >= time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	default:
		return strconv.Itoa(int(d.Minutes())) + "m"
	}
}

func (v *Views) summarize(row engine.StatusRow) certSummary {
	now := v.now()
	s := certSummary{
		Name:         row.Name,
		CA:           row.CA,
		Domains:      strings.Join(row.Domains, ", "),
		Serial:       row.Serial,
		Expires:      "-",
		ExpiresIn:    "-",
		RenewAt:      viewTimePtr(row.RenewAt),
		ARIState:     "not supported by CA",
		TargetsTotal: len(row.Targets),
		Healthy:      row.Healthy(),
	}
	if row.Issued {
		s.Expires = viewTime(row.NotAfter)
		if row.NotAfter.After(now) {
			s.ExpiresIn = humanDuration(row.NotAfter.Sub(now))
		} else {
			s.ExpiresIn = "expired"
		}
	}
	if row.ARIWindowStart != nil && row.ARIWindowEnd != nil {
		s.ARIState = viewTime(*row.ARIWindowStart) + " .. " + viewTime(*row.ARIWindowEnd)
	}
	if row.LastRenewal != nil {
		lr := row.LastRenewal
		switch {
		case lr.FinishedAt == nil:
			s.LastRenewal = "running (" + lr.Trigger + ")"
		case lr.Success:
			s.LastRenewal = "ok " + viewTime(*lr.FinishedAt) + " (" + lr.Trigger + ")"
		default:
			s.LastRenewal = "failed " + viewTime(*lr.FinishedAt) + " (" + lr.Trigger + ")"
		}
	}
	for _, t := range row.Targets {
		if t.Current {
			s.TargetsCurrent++
		}
	}
	if len(row.Problems) > 0 {
		s.Problem = row.Problems[0]
	}
	return s
}

func (v *Views) Dashboard() (dashboardView, error) {
	rows, err := v.status.Status()
	if err != nil {
		return dashboardView{}, err
	}
	dv := dashboardView{Total: len(rows), NextRenewal: "-"}
	var next *time.Time
	var nextName string
	for _, row := range rows {
		s := v.summarize(row)
		if s.Healthy {
			dv.HealthyN++
		} else {
			dv.ProblemN++
		}
		if row.RenewAt != nil && (next == nil || row.RenewAt.Before(*next)) {
			next, nextName = row.RenewAt, row.Name
		}
		dv.Certs = append(dv.Certs, s)
	}
	if next != nil {
		dv.NextRenewal = viewTime(*next) + " (" + nextName + ")"
	}
	return dv, nil
}

// CertDetail returns the detail view, or ok=false for names not in the
// configuration.
func (v *Views) CertDetail(name string) (certDetailView, bool, error) {
	rows, err := v.status.Status()
	if err != nil {
		return certDetailView{}, false, err
	}
	var row *engine.StatusRow
	for i := range rows {
		if rows[i].Name == name {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		return certDetailView{}, false, nil
	}

	d := certDetailView{
		certSummary:    v.summarize(*row),
		DomainList:     row.Domains,
		ARIWindowStart: viewTimePtr(row.ARIWindowStart),
		ARIWindowEnd:   viewTimePtr(row.ARIWindowEnd),
		ARINextCheck:   viewTimePtr(row.ARINextCheck),
		Problems:       row.Problems,
	}
	for _, t := range row.Targets {
		d.Targets = append(d.Targets, targetView{
			Label:     t.Label,
			Connector: t.Connector,
			Current:   t.Current,
			Verified:  t.Verified,
			When:      viewTimePtr(t.When),
			Error:     t.Error,
		})
	}

	renewals, err := v.hist.ListRenewals(name, renewalHistoryLimit)
	if err != nil {
		return certDetailView{}, false, err
	}
	for _, r := range renewals {
		d.Renewals = append(d.Renewals, renewalView{
			Started:  viewTime(r.StartedAt),
			Trigger:  r.Trigger,
			Success:  r.Success,
			Pending:  r.FinishedAt == nil,
			Error:    r.Error,
			Serial:   r.NewSerial,
			NotAfter: viewTimePtr(r.NewNotAfter),
		})
	}
	deployments, err := v.hist.ListDeployments(name, deploymentHistoryLimit)
	if err != nil {
		return certDetailView{}, false, err
	}
	for _, dep := range deployments {
		d.Deployments = append(d.Deployments, deploymentView{
			Started:   viewTime(dep.StartedAt),
			Target:    dep.Target,
			Connector: dep.Connector,
			Success:   dep.Success,
			Verified:  dep.Verified,
			Error:     firstNonEmpty(dep.Error, dep.VerifyError),
		})
	}
	return d, true, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
