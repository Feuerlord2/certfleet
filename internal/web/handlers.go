package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/feuerlord2/certfleet/internal/engine"
)

func (s *Server) buildMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.requireAuth(s.handleDashboard))
	mux.HandleFunc("GET /certs/{name}", s.requireAuth(s.handleCertDetail))
	mux.HandleFunc("POST /certs/{name}/renew", s.requireAuth(s.requireCSRF(s.handleRenew)))
	mux.HandleFunc("POST /certs/{name}/deploy", s.requireAuth(s.requireCSRF(s.handleRedeploy)))
	mux.HandleFunc("GET /login", s.handleLoginForm)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.requireAuth(s.requireCSRF(s.handleLogout)))
	mux.Handle("GET /static/", http.FileServerFS(staticFS))
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	return securityHeaders(mux)
}

// flashMessages is a fixed whitelist: the msg query parameter selects one
// of these, so no request-controlled text is ever reflected.
var flashMessages = map[string]string{
	"renew-queued":  "Renewal queued. The outcome will appear in the renewal history.",
	"deploy-queued": "Redeploy queued. The outcome will appear in the deployment history.",
	"busy":          "Another operation is running. Try again shortly.",
	"cooldown":      "Manual renewal for this certificate is on cooldown. Try again later.",
}

type pageData struct {
	Title   string
	CSRF    string
	Flash   string
	Refresh bool
	Data    any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page, title string, data any) {
	pd := pageData{Title: title, Data: data}
	if sess := sessionFrom(r); sess != nil {
		pd.CSRF = sess.csrf
	}
	pd.Flash = flashMessages[r.URL.Query().Get("msg")]
	pd.Refresh = page == "dashboard.html" || page == "cert.html"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, page, pd); err != nil {
		s.log.Error("rendering template", "page", page, "err", err)
	}
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	dv, err := s.views.Dashboard()
	if err != nil {
		s.log.Error("building dashboard", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard.html", "certfleet", dv)
}

func (s *Server) handleCertDetail(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	d, ok, err := s.views.CertDetail(name)
	if err != nil {
		s.log.Error("building certificate detail", "cert", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "cert.html", d.Name+" - certfleet", d)
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	s.handleAction(w, r, "renew-queued", s.actions.RenewNow)
}

func (s *Server) handleRedeploy(w http.ResponseWriter, r *http.Request) {
	s.handleAction(w, r, "deploy-queued", s.actions.Redeploy)
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request, okMsg string, action func(string) error) {
	name := r.PathValue("name")
	err := action(name)
	var cooldown *engine.CooldownError
	switch {
	case errors.Is(err, engine.ErrUnknownCertificate):
		http.NotFound(w, r)
		return
	case errors.Is(err, engine.ErrBusy):
		okMsg = "busy"
	case errors.As(err, &cooldown):
		okMsg = "cooldown"
	case err != nil:
		s.log.Error("web action failed", "cert", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	default:
		s.log.Info("web action accepted", "cert", name, "ip", peerIP(r))
	}
	http.Redirect(w, r, "/certs/"+name+"?msg="+okMsg, http.StatusSeeOther)
}

type loginView struct {
	Error string
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "login.html", "login - certfleet", loginView{})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := peerIP(r)
	if ok, retry := s.limiter.allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.render(w, r, http.StatusTooManyRequests, "login.html", "login - certfleet",
			loginView{Error: "Too many failed attempts. Try again in " + retry.Round(time.Second).String() + "."})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !VerifyPassword(s.cfg.PasswordHash, []byte(r.PostFormValue("password"))) {
		s.limiter.fail(ip)
		s.log.Warn("failed web login", "ip", ip)
		s.render(w, r, http.StatusUnauthorized, "login.html", "login - certfleet",
			loginView{Error: "Wrong password."})
		return
	}
	s.limiter.success(ip)
	// Always a fresh token, never one that existed before authentication:
	// session fixation defense.
	sess := s.sessions.create()
	s.setSessionCookie(w, sess.token, 0)
	s.log.Info("web login", "ip", ip)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil {
		s.sessions.delete(sess.token)
	}
	s.setSessionCookie(w, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// handleHealthz is liveness only: no auth, no state, no version.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("ok\n"))
}
