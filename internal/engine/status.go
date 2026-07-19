package engine

import (
	"fmt"
	"time"

	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/store"
)

type TargetStatus struct {
	Label     string
	Connector string
	Current   bool
	Verified  bool
	Error     string
	When      *time.Time
}

type StatusRow struct {
	Name           string
	CA             string
	Domains        []string
	Issued         bool
	Serial         string
	NotAfter       time.Time
	RenewAt        *time.Time
	ARIWindowStart *time.Time
	ARIWindowEnd   *time.Time
	ARINextCheck   *time.Time
	LastRenewal    *store.Renewal
	Targets        []TargetStatus
	Problems       []string
}

func (r *StatusRow) Healthy() bool { return len(r.Problems) == 0 }

// Status reports the state of every configured certificate against the
// store: issuance, expiry, schedule, and per-target deployment state.
func (e *Engine) Status() ([]StatusRow, error) {
	now := e.now()
	var rows []StatusRow
	for i := range e.cfg.Certificates {
		cc := &e.cfg.Certificates[i]
		row := StatusRow{Name: cc.Name, CA: cc.CA, Domains: cc.Domains}

		rec, err := e.st.GetCertificate(cc.Name)
		if err != nil {
			row.Problems = append(row.Problems, "not issued")
			rows = append(rows, row)
			continue
		}
		row.Issued = rec.Issued()
		row.Serial = rec.Serial
		row.NotAfter = rec.NotAfter
		row.RenewAt = rec.RenewAt
		row.ARIWindowStart = rec.ARIWindowStart
		row.ARIWindowEnd = rec.ARIWindowEnd
		row.ARINextCheck = rec.ARINextCheck
		if lr, err := e.st.LatestRenewal(cc.Name); err == nil {
			row.LastRenewal = lr
			if !lr.Success && lr.FinishedAt != nil {
				row.Problems = append(row.Problems, fmt.Sprintf("last renewal failed: %s", lr.Error))
			}
		}
		if !rec.Issued() {
			row.Problems = append(row.Problems, "not issued")
			rows = append(rows, row)
			continue
		}
		if !rec.NotAfter.After(now) {
			row.Problems = append(row.Problems, "certificate expired")
		}

		mat, err := connector.NewMaterial(rec.CertPEM, rec.ChainPEM, rec.KeyPEM)
		if err != nil {
			row.Problems = append(row.Problems, "stored certificate is corrupt")
			rows = append(rows, row)
			continue
		}
		for j := range cc.Deploy {
			t := &cc.Deploy[j]
			ts := TargetStatus{Label: t.Label, Connector: t.Connector}
			d, err := e.st.LatestDeployment(cc.Name, t.Label)
			if err == nil {
				ts.When = d.FinishedAt
				ts.Verified = d.Verified
				if d.Error != "" {
					ts.Error = d.Error
				} else if d.VerifyError != "" {
					ts.Error = d.VerifyError
				}
			}
			ts.Current = e.targetCurrent(cc.Name, t, mat)
			if !ts.Current {
				problem := fmt.Sprintf("target %s not current", t.Label)
				if ts.Error != "" {
					problem += ": " + ts.Error
				}
				row.Problems = append(row.Problems, problem)
			}
			row.Targets = append(row.Targets, ts)
		}
		rows = append(rows, row)
	}
	return rows, nil
}
