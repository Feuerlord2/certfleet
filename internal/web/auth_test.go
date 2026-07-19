package web

import (
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Errorf("hash = %q, want RFC 9106 parameter set", hash)
	}
	if !VerifyPassword(hash, []byte("correct horse battery staple")) {
		t.Error("correct password must verify")
	}
	if VerifyPassword(hash, []byte("wrong")) {
		t.Error("wrong password must not verify")
	}

	h2, _ := HashPassword([]byte("correct horse battery staple"))
	if h2 == hash {
		t.Error("two hashes of the same password must differ (random salt)")
	}
}

func TestVerifyPasswordUsesEmbeddedParams(t *testing.T) {
	// A hash produced with weaker parameters than the current defaults
	// must still verify: parameters come from the hash, not the code.
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("pw"), salt, 1, 8*1024, 1, 32)
	phc := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", 8*1024, 1, 1,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	if !VerifyPassword(phc, []byte("pw")) {
		t.Error("hash with non-default parameters must verify")
	}
}

func TestVerifyPasswordRejectsMalformed(t *testing.T) {
	good, _ := HashPassword([]byte("pw"))
	cases := []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=18$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=0,t=0,p=0$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=4$!!!$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$!!!",
		strings.Replace(good, "argon2id", "argon2id$extra", 1),
	}
	for _, phc := range cases {
		if VerifyPassword(phc, []byte("pw")) {
			t.Errorf("malformed hash %q must not verify", phc)
		}
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var testEpoch = time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

func TestSessionLifecycle(t *testing.T) {
	clk := &testClock{t: testEpoch}
	ss := newSessionStore(30*time.Minute, 12*time.Hour, clk.Now)

	sess := ss.create()
	if len(sess.token) < 40 || len(sess.csrf) < 40 {
		t.Fatalf("tokens too short: %d/%d", len(sess.token), len(sess.csrf))
	}
	if sess.token == sess.csrf {
		t.Fatal("session and CSRF tokens must differ")
	}
	if got := ss.get(sess.token); got != sess {
		t.Fatal("get must return the live session")
	}
	if ss.get("nosuch") != nil {
		t.Fatal("unknown token must return nil")
	}

	t.Run("activity keeps the session alive", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			clk.Advance(20 * time.Minute)
			if ss.get(sess.token) == nil {
				t.Fatal("session expired despite activity within idle window")
			}
		}
	})

	t.Run("idle expiry", func(t *testing.T) {
		clk.Advance(31 * time.Minute)
		if ss.get(sess.token) != nil {
			t.Fatal("session must expire after idle window")
		}
	})

	t.Run("absolute expiry despite activity", func(t *testing.T) {
		sess := ss.create()
		for i := 0; i < 36; i++ { // 36 * 20m = 12h of constant activity
			clk.Advance(20 * time.Minute)
			ss.get(sess.token)
		}
		clk.Advance(time.Minute)
		if ss.get(sess.token) != nil {
			t.Fatal("session must expire at absolute max despite activity")
		}
	})

	t.Run("delete", func(t *testing.T) {
		sess := ss.create()
		ss.delete(sess.token)
		if ss.get(sess.token) != nil {
			t.Fatal("deleted session must be gone")
		}
	})
}

func TestLoginLimiterBackoff(t *testing.T) {
	clk := &testClock{t: testEpoch}
	l := newLoginLimiter(clk.Now)
	ip := "192.0.2.7"

	if ok, _ := l.allow(ip); !ok {
		t.Fatal("fresh IP must be allowed")
	}

	// Backoff doubles: 1s, 2s, 4s, ...
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		l.fail(ip)
		ok, retry := l.allow(ip)
		if ok {
			t.Fatalf("attempt %d: must be blocked", i+1)
		}
		if retry != want {
			t.Fatalf("attempt %d: retry = %v, want %v", i+1, retry, want)
		}
		clk.Advance(want)
		if ok, _ := l.allow(ip); !ok {
			t.Fatalf("attempt %d: must be allowed after backoff elapsed", i+1)
		}
	}

	t.Run("cap at five minutes", func(t *testing.T) {
		for i := 0; i < 20; i++ {
			l.fail(ip)
		}
		_, retry := l.allow(ip)
		if retry > 5*time.Minute {
			t.Errorf("retry = %v, want capped at 5m", retry)
		}
	})

	t.Run("other IPs unaffected", func(t *testing.T) {
		if ok, _ := l.allow("203.0.113.5"); !ok {
			t.Error("unrelated IP must not be blocked")
		}
	})

	t.Run("success clears state", func(t *testing.T) {
		clk.Advance(6 * time.Minute)
		l.success(ip)
		l.fail(ip)
		_, retry := l.allow(ip)
		if retry != time.Second {
			t.Errorf("retry after reset = %v, want backoff restarted at 1s", retry)
		}
	})

	t.Run("state forgotten after an hour", func(t *testing.T) {
		clk.Advance(time.Hour + time.Minute)
		l.fail(ip)
		_, retry := l.allow(ip)
		if retry != time.Second {
			t.Errorf("retry = %v, want stale failures forgotten", retry)
		}
	})
}
