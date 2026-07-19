package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/feuerlord2/certfleet/internal/engine"
)

func (a *app) cmdStatus(args []string) int {
	fs := a.flagSet("status")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}
	// Status only reads; no lock, so it works while the daemon runs.
	cfg, st, cleanup, err := a.open(false)
	if err != nil {
		return a.fail(err)
	}
	defer cleanup()

	rows, err := engine.New(cfg, st, a.log).Status()
	if err != nil {
		return a.fail(err)
	}
	printStatus(a.stdout, rows, time.Now())

	for _, r := range rows {
		if !r.Healthy() {
			return exitFailure
		}
	}
	return exitOK
}

func printStatus(w io.Writer, rows []engine.StatusRow, now time.Time) {
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tDOMAINS\tSERIAL\tEXPIRES\tRENEW AT\tTARGETS\tSTATUS")
	for _, r := range rows {
		domains := "-"
		if len(r.Domains) > 0 {
			domains = r.Domains[0]
			if len(r.Domains) > 1 {
				domains += fmt.Sprintf(" (+%d)", len(r.Domains)-1)
			}
		}
		serial, expires, renewAt := "-", "-", "-"
		if r.Issued {
			serial = shorten(r.Serial, 12)
			expires = fmt.Sprintf("%s (%s)", r.NotAfter.Local().Format("2006-01-02"), humanUntil(now, r.NotAfter))
		}
		if r.RenewAt != nil {
			renewAt = r.RenewAt.Local().Format("2006-01-02 15:04")
		}
		current := 0
		for _, t := range r.Targets {
			if t.Current {
				current++
			}
		}
		targets := fmt.Sprintf("%d/%d current", current, len(r.Targets))
		status := "OK"
		if !r.Healthy() {
			status = r.Problems[0]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.Name, domains, serial, expires, renewAt, targets, status)
	}
	tw.Flush()
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func humanUntil(now, t time.Time) string {
	d := t.Sub(now)
	if d < 0 {
		return "expired " + humanDuration(-d) + " ago"
	}
	return humanDuration(d)
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
}
