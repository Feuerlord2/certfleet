//go:build unix

package lockfile

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestAcquireExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db.lock")

	l1, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Acquire(path); err == nil {
		t.Fatal("second Acquire must fail while the lock is held")
	} else if !strings.Contains(err.Error(), "another certfleet process") {
		t.Errorf("error = %v", err)
	}

	if err := l1.Release(); err != nil {
		t.Fatal(err)
	}

	l2, err := Acquire(path)
	if err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	l2.Release()
}
