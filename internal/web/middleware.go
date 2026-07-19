package web

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"
)

type ctxKey int

const sessionKey ctxKey = 0

// securityHeaders applies the hardening header set to every response.
// Static assets are the only cacheable responses; everything else is
// no-store so authenticated pages never land in caches or history.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "public, max-age=3600")
		} else {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// peerIP is the TCP peer address. X-Forwarded-For is deliberately not
// consulted: it is attacker-controlled unless a trusted proxy strips it,
// and certfleet's UI is not designed to sit behind one.
func peerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure is deliberately conditional, see below
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		// Secure iff TLS: on plain loopback it protects nothing, and
		// Safari/WebKit does not reliably honor Secure cookies over
		// http://127.0.0.1, which would break the SSH-tunnel login.
		Secure: s.cfg.TLSEnabled(),
	})
}

// requireAuth gates a handler on a live session and stores the session
// in the request context.
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		sess := s.sessions.get(cookie.Value)
		if sess == nil {
			s.setSessionCookie(w, "", -1)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), sessionKey, sess)))
	}
}

func sessionFrom(r *http.Request) *session {
	sess, _ := r.Context().Value(sessionKey).(*session)
	return sess
}

// requireCSRF enforces the per-session token on POSTs. It must wrap
// handlers inside requireAuth.
func (s *Server) requireCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := sessionFrom(r)
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		token := r.PostFormValue("csrf")
		if sess == nil || token == "" ||
			subtle.ConstantTimeCompare([]byte(token), []byte(sess.csrf)) != 1 {
			s.log.Warn("rejected POST with bad CSRF token", "path", r.URL.Path, "ip", peerIP(r))
			http.Error(w, "invalid CSRF token", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
