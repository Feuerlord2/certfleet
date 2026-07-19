//go:build unix

// Package lockfile prevents the daemon and cron-invoked commands from
// mutating state concurrently. flock is advisory but both parties are
// certfleet, which is the scenario being guarded; SQLite's busy_timeout
// remains as a backstop.
package lockfile

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

type Lock struct {
	f *os.File
}

// Acquire takes an exclusive non-blocking flock on path, failing fast if
// another certfleet process holds it.
func Acquire(path string) (*Lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, fmt.Errorf("another certfleet process is running (lock %s is held)", path)
		}
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	f.Truncate(0)
	f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	return &Lock{f: f}, nil
}

func (l *Lock) Release() error {
	defer l.f.Close()
	return syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
}
