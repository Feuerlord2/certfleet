package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// RFC 9106 second recommended parameter set.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	argonSaltLen = 16
	argonKeyLen  = 32
)

// HashPassword produces a PHC-format argon2id string for the config.
func HashPassword(password []byte) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks a password against a PHC argon2id string using
// the parameters embedded in the hash. Malformed hashes verify as false;
// the comparison is constant-time.
func VerifyPassword(phc string, password []byte) bool {
	parts := strings.Split(phc, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false
	}
	if memory == 0 || timeCost == 0 || threads == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 1024 {
		return false
	}
	got := argon2.IDKey(password, salt, timeCost, memory, threads, uint32(len(want))) // #nosec G115 -- len(want) bounded to 1024 above
	return subtle.ConstantTimeCompare(got, want) == 1
}

type session struct {
	token    string
	csrf     string
	created  time.Time
	lastSeen time.Time
}

// sessionStore holds server-side sessions in memory: a daemon restart
// logs the admin out, and session state never touches the database.
type sessionStore struct {
	mu   sync.Mutex
	m    map[string]*session
	idle time.Duration
	max  time.Duration
	now  func() time.Time
}

func newSessionStore(idle, max time.Duration, now func() time.Time) *sessionStore {
	return &sessionStore{m: map[string]*session{}, idle: idle, max: max, now: now}
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// create mints a fresh session. Login always calls this, never reuses a
// pre-login token (fixation defense).
func (s *sessionStore) create() *session {
	sess := &session{
		token:   randomToken(),
		csrf:    randomToken(),
		created: s.now(),
	}
	sess.lastSeen = sess.created
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.m[sess.token] = sess
	return sess
}

// get returns the live session for a token, bumping its idle timer, or
// nil if the token is unknown or expired.
func (s *sessionStore) get(token string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[token]
	if !ok {
		return nil
	}
	now := s.now()
	if s.expiredLocked(sess, now) {
		delete(s.m, token)
		return nil
	}
	sess.lastSeen = now
	return sess
}

func (s *sessionStore) delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, token)
}

func (s *sessionStore) expiredLocked(sess *session, now time.Time) bool {
	return now.Sub(sess.lastSeen) > s.idle || now.Sub(sess.created) > s.max
}

func (s *sessionStore) pruneLocked() {
	now := s.now()
	for token, sess := range s.m {
		if s.expiredLocked(sess, now) {
			delete(s.m, token)
		}
	}
}

const (
	limiterBase   = time.Second
	limiterCap    = 5 * time.Minute
	limiterForget = time.Hour
)

type ipState struct {
	failures     int
	blockedUntil time.Time
	lastFailure  time.Time
}

// loginLimiter applies per-IP exponential backoff to failed logins. It
// keys on the TCP peer address only; X-Forwarded-For is deliberately
// ignored (see ARCHITECTURE.md).
type loginLimiter struct {
	mu  sync.Mutex
	m   map[string]*ipState
	now func() time.Time
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	return &loginLimiter{m: map[string]*ipState{}, now: now}
}

// allow reports whether ip may attempt a login now, and if not, how long
// until it may.
func (l *loginLimiter) allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for k, st := range l.m {
		if now.Sub(st.lastFailure) > limiterForget {
			delete(l.m, k)
		}
	}
	st, ok := l.m[ip]
	if !ok || !now.Before(st.blockedUntil) {
		return true, 0
	}
	return false, st.blockedUntil.Sub(now)
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.m[ip]
	if ok && l.now().Sub(st.lastFailure) > limiterForget {
		ok = false
	}
	if !ok {
		st = &ipState{}
		l.m[ip] = st
	}
	st.failures++
	delay := limiterBase << (st.failures - 1)
	if delay > limiterCap || delay <= 0 {
		delay = limiterCap
	}
	now := l.now()
	st.lastFailure = now
	st.blockedUntil = now.Add(delay)
}

func (l *loginLimiter) success(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}
