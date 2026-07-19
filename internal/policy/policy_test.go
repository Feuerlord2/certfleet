package policy

import (
	"math/rand/v2"
	"testing"
	"time"
)

var t0 = time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

func newRand(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, seed))
}

func TestFallbackRenewAt(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		fraction  float64
		maxJitter time.Duration
		// wantMin/wantMax bound the acceptable result (jitter is random).
		wantMin time.Time
		wantMax time.Time
	}{
		{
			name:      "47-day cert, third of lifetime, no jitter",
			notBefore: t0,
			notAfter:  t0.Add(47 * day),
			fraction:  1.0 / 3.0,
			wantMin:   t0.Add(47 * day).Add(-time.Duration(float64(47*day) / 3)),
			wantMax:   t0.Add(47 * day).Add(-time.Duration(float64(47*day) / 3)),
		},
		{
			name:      "90-day cert matches the 30-days-left heuristic",
			notBefore: t0,
			notAfter:  t0.Add(90 * day),
			fraction:  1.0 / 3.0,
			wantMin:   t0.Add(60 * day),
			wantMax:   t0.Add(60 * day),
		},
		{
			name:      "jitter only moves renewal earlier",
			notBefore: t0,
			notAfter:  t0.Add(47 * day),
			fraction:  1.0 / 3.0,
			maxJitter: 8 * time.Hour,
			wantMin:   t0.Add(47 * day).Add(-time.Duration(float64(47*day) / 3)).Add(-8 * time.Hour),
			wantMax:   t0.Add(47 * day).Add(-time.Duration(float64(47*day) / 3)),
		},
		{
			name:      "half fraction",
			notBefore: t0,
			notAfter:  t0.Add(40 * day),
			fraction:  0.5,
			wantMin:   t0.Add(20 * day),
			wantMax:   t0.Add(20 * day),
		},
		{
			name:      "jitter never lands before notBefore",
			notBefore: t0,
			notAfter:  t0.Add(2 * time.Hour),
			fraction:  0.9,
			maxJitter: 240 * time.Hour,
			wantMin:   t0,
			wantMax:   t0.Add(2 * time.Hour),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for seed := uint64(0); seed < 50; seed++ {
				got := FallbackRenewAt(tt.notBefore, tt.notAfter, tt.fraction, tt.maxJitter, newRand(seed))
				if got.Before(tt.wantMin) || got.After(tt.wantMax) {
					t.Fatalf("seed %d: renewAt = %v, want in [%v, %v]", seed, got, tt.wantMin, tt.wantMax)
				}
			}
		})
	}
}

func TestFallbackRenewAtDeterministic(t *testing.T) {
	a := FallbackRenewAt(t0, t0.Add(47*24*time.Hour), 1.0/3.0, 8*time.Hour, newRand(7))
	b := FallbackRenewAt(t0, t0.Add(47*24*time.Hour), 1.0/3.0, 8*time.Hour, newRand(7))
	if !a.Equal(b) {
		t.Errorf("same seed must give the same renewal time: %v != %v", a, b)
	}
}

func TestRenewAtFromWindow(t *testing.T) {
	tests := []struct {
		name   string
		window Window
	}{
		{"normal window", Window{Start: t0, End: t0.Add(48 * time.Hour)}},
		{"short window", Window{Start: t0, End: t0.Add(time.Second)}},
		{"window in the past", Window{Start: t0.Add(-48 * time.Hour), End: t0.Add(-24 * time.Hour)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for seed := uint64(0); seed < 50; seed++ {
				got := RenewAtFromWindow(tt.window, newRand(seed))
				if got.Before(tt.window.Start) || !got.Before(tt.window.End) {
					t.Fatalf("seed %d: %v outside [%v, %v)", seed, got, tt.window.Start, tt.window.End)
				}
			}
		})
	}

	t.Run("degenerate window returns start", func(t *testing.T) {
		w := Window{Start: t0, End: t0}
		if got := RenewAtFromWindow(w, newRand(1)); !got.Equal(t0) {
			t.Errorf("got %v, want %v", got, t0)
		}
		w = Window{Start: t0, End: t0.Add(-time.Hour)}
		if got := RenewAtFromWindow(w, newRand(1)); !got.Equal(t0) {
			t.Errorf("inverted window: got %v, want start", got)
		}
	})

	t.Run("past window yields past instant", func(t *testing.T) {
		w := Window{Start: t0.Add(-48 * time.Hour), End: t0.Add(-24 * time.Hour)}
		got := RenewAtFromWindow(w, newRand(3))
		if !Due(t0, got) {
			t.Errorf("renewal from a past window must be immediately due, got %v", got)
		}
	})
}

func TestReconcileARI(t *testing.T) {
	w := Window{Start: t0.Add(24 * time.Hour), End: t0.Add(72 * time.Hour)}
	inside := t0.Add(30 * time.Hour)
	before := t0.Add(2 * time.Hour)
	after := t0.Add(100 * time.Hour)

	tests := []struct {
		name     string
		stored   *time.Time
		window   Window
		wantKeep *time.Time
	}{
		{"stored inside window is kept", &inside, w, &inside},
		{"stored before window is re-rolled", &before, w, nil},
		{"stored after window is re-rolled", &after, w, nil},
		{"nil stored rolls fresh", nil, w, nil},
		{"stored at window start is kept", &w.Start, w, &w.Start},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ReconcileARI(tt.stored, tt.window, newRand(9))
			if tt.wantKeep != nil {
				if !got.Equal(*tt.wantKeep) {
					t.Fatalf("got %v, want stored %v kept", got, *tt.wantKeep)
				}
				return
			}
			if got.Before(tt.window.Start) || !got.Before(tt.window.End) {
				t.Fatalf("re-rolled time %v outside window [%v, %v)", got, tt.window.Start, tt.window.End)
			}
		})
	}

	t.Run("restart stability", func(t *testing.T) {
		first := ReconcileARI(nil, w, newRand(1))
		second := ReconcileARI(&first, w, newRand(2))
		if !second.Equal(first) {
			t.Errorf("re-poll with unchanged window must keep the choice: %v != %v", second, first)
		}
	})
}

func TestDue(t *testing.T) {
	tests := []struct {
		name    string
		now     time.Time
		renewAt time.Time
		want    bool
	}{
		{"before schedule", t0, t0.Add(time.Hour), false},
		{"exactly at schedule", t0, t0, true},
		{"after schedule", t0.Add(time.Hour), t0, true},
	}
	for _, tt := range tests {
		if got := Due(tt.now, tt.renewAt); got != tt.want {
			t.Errorf("%s: Due = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestNextARICheck(t *testing.T) {
	if got := NextARICheck(t0, 0); !got.Equal(t0.Add(DefaultARIRecheck)) {
		t.Errorf("no Retry-After: got %v, want default %v", got, DefaultARIRecheck)
	}
	if got := NextARICheck(t0, 21600*time.Second); !got.Equal(t0.Add(6 * time.Hour)) {
		t.Errorf("Retry-After honored: got %v", got)
	}
	if got := NextARICheck(t0, -time.Hour); !got.Equal(t0.Add(DefaultARIRecheck)) {
		t.Errorf("negative Retry-After: got %v, want default", got)
	}
}
