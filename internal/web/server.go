// Package web is certfleet's built-in UI: an observation-and-trigger
// surface, never an admin surface. It renders fleet state and accepts
// exactly two actions (renew now, redeploy). It never touches
// configuration and never sees key material; see ARCHITECTURE.md.
package web

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/feuerlord2/certfleet/internal/config"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 16 << 10
	maxFormBytes      = 4 << 10
	shutdownGrace     = 10 * time.Second
	sessionCookie     = "certfleet_session"
)

type Server struct {
	cfg      *config.Web
	views    *Views
	actions  Actions
	log      *slog.Logger
	sessions *sessionStore
	limiter  *loginLimiter
	tmpl     *template.Template
	handler  http.Handler
	now      func() time.Time
	addr     atomic.Value // string: bound address, set once serving
}

type ServerOption func(*Server)

// WithServerClock injects a clock for session/limiter tests.
func WithServerClock(now func() time.Time) ServerOption {
	return func(s *Server) { s.now = now }
}

func NewServer(cfg *config.Web, views *Views, actions Actions, log *slog.Logger, opts ...ServerOption) (*Server, error) {
	// config validation already enforces these; keep the server fail-closed
	// even if it is ever constructed another way.
	if cfg.PasswordHash == "" {
		return nil, errors.New("web: refusing to start without a password_hash")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("web: listen %q: %w", cfg.Listen, err)
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !loopback && !cfg.TLSEnabled() {
		return nil, fmt.Errorf("web: refusing non-loopback listen %s without TLS", cfg.Listen)
	}

	tmpl, err := template.ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:     cfg,
		views:   views,
		actions: actions,
		log:     log,
		tmpl:    tmpl,
		now:     time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	s.sessions = newSessionStore(cfg.SessionIdle.Std(), cfg.SessionMax.Std(), s.now)
	s.limiter = newLoginLimiter(s.now)
	s.views.now = s.now
	s.handler = s.buildMux()
	return s, nil
}

// Handler exposes the full middleware-wrapped handler for tests.
func (s *Server) Handler() http.Handler { return s.handler }

// Addr returns the bound listen address once the server is serving.
func (s *Server) Addr() string {
	addr, _ := s.addr.Load().(string)
	return addr
}

// ListenAndServe runs the hardened HTTP server until ctx is canceled,
// then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}

	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("web: listening on %s: %w", s.cfg.Listen, err)
	}
	if s.cfg.TLSEnabled() {
		ln = tls.NewListener(ln, &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: s.getCertificate,
		})
	}
	s.addr.Store(ln.Addr().String())
	s.log.Info("web UI listening", "addr", ln.Addr().String(), "tls", s.cfg.TLSEnabled())

	done := make(chan struct{})
	go func() { // #nosec G118 -- shutdown must outlive the canceled serve context
		defer close(done)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			s.log.Warn("web server shutdown", "err", err)
		}
	}()

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		s.log.Info("web UI stopped")
		return nil
	}
	return err
}

// getCertificate re-reads the certificate from disk on every handshake,
// so a renewal of certfleet's own UI certificate (deployed by the local
// connector) goes live immediately with no reload.
func (s *Server) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(s.cfg.TLS.Cert, s.cfg.TLS.Key)
	if err != nil {
		s.log.Error("loading web UI certificate", "err", err)
		return nil, err
	}
	return &cert, nil
}
