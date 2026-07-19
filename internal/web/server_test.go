package web_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certificate"

	"github.com/feuerlord2/certfleet/internal/acmeclient"
	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/store"
	"github.com/feuerlord2/certfleet/internal/testkit"
	"github.com/feuerlord2/certfleet/internal/web"
)

const testPassword = "correct horse battery staple"

var testEpoch2 = time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeACME struct {
	t     *testing.T
	clk   *clock
	mu    sync.Mutex
	block chan struct{}
}

func (f *fakeACME) SetupDNS01(*config.DNSProvider) error { return nil }
func (f *fakeACME) SetupHTTP01(string) error             { return nil }

func (f *fakeACME) Obtain(domains []string, keyType, replaces string) (*acmeclient.Issued, error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	nb := f.clk.Now()
	certPEM, keyPEM, leaf := testkit.SelfSignedValidity(f.t, nb, nb.Add(47*24*time.Hour), domains...)
	return &acmeclient.Issued{
		CertPEM: certPEM, KeyPEM: keyPEM, Leaf: leaf,
		Serial: fmt.Sprintf("%x", leaf.SerialNumber), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
	}, nil
}

func (f *fakeACME) RenewalInfo(*x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	return nil, acmeclient.ErrNoARI
}

func init() {
	connector.Register("webtest", func(raw []byte) (connector.Connector, error) {
		return nopConnector{}, nil
	})
}

type nopConnector struct{}

func (nopConnector) Name() string                                     { return "webtest" }
func (nopConnector) Deploy(context.Context, connector.Material) error { return nil }
func (nopConnector) Verify(context.Context, connector.Material) error { return nil }

type fixture struct {
	t      *testing.T
	clk    *clock
	acme   *fakeACME
	st     *store.Store
	eng    *engine.Engine
	runner *engine.Runner
	srv    *web.Server
	ts     *httptest.Server
	client *http.Client
}

// newFixture builds a full stack: real store containing an issued
// certificate with genuine private-key PEM, engine over a fake CA, the
// runner, and the web server behind an httptest listener.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	clk := &clock{t: testEpoch2}
	acme := &fakeACME{t: t, clk: clk}

	hash, err := web.HashPassword([]byte(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		State: filepath.Join(t.TempDir(), "state.db"),
		ACME:  []config.CA{{Name: "ca", Directory: "https://ca.example/dir", Email: "ops@example.com"}},
		Renewal: config.Renewal{
			Fraction: 1.0 / 3.0, Jitter: 0, CheckInterval: config.Duration(time.Hour),
		},
		Web: &config.Web{
			Listen:        "127.0.0.1:0",
			PasswordHash:  hash,
			SessionIdle:   config.Duration(30 * time.Minute),
			SessionMax:    config.Duration(12 * time.Hour),
			RenewCooldown: config.Duration(10 * time.Minute),
		},
		Certificates: []config.Certificate{{
			Name: "web-cert", CA: "ca", Domains: []string{"example.com"}, KeyType: "ec256",
			Challenge: config.Challenge{Type: "http-01"},
			Deploy: []config.Target{{
				Connector: "webtest", Label: "t1", Raw: []byte("connector: webtest\n"),
			}},
		}},
	}
	st, err := store.Open(cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := engine.New(cfg, st, log,
		engine.WithClock(clk.Now),
		engine.WithACMEFactory(func(*config.CA) (engine.ACME, error) { return acme, nil }),
	)
	if err := eng.Issue(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	rec, err := st.GetCertificate("web-cert")
	if err != nil || !strings.Contains(string(rec.KeyPEM), "PRIVATE KEY") {
		t.Fatalf("fixture must hold real key material in the store: %v", err)
	}

	runner := engine.NewRunner(eng, cfg.Web.RenewCooldown.Std())
	srv, err := web.NewServer(cfg.Web, web.NewViews(eng, st), runner, log,
		web.WithServerClock(clk.Now))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &fixture{t: t, clk: clk, acme: acme, st: st, eng: eng, runner: runner, srv: srv, ts: ts, client: client}
}

func (f *fixture) get(path string) *http.Response {
	f.t.Helper()
	resp, err := f.client.Get(f.ts.URL + path)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *fixture) post(path string, form url.Values) *http.Response {
	f.t.Helper()
	resp, err := f.client.PostForm(f.ts.URL+path, form)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) login(password string) *http.Response {
	return f.post("/login", url.Values{"password": {password}})
}

func (f *fixture) mustLogin() {
	f.t.Helper()
	resp := f.login(testPassword)
	body(f.t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		f.t.Fatalf("login = %d, want 303", resp.StatusCode)
	}
}

// csrfToken pulls the token out of a rendered page.
func (f *fixture) csrfToken() string {
	f.t.Helper()
	b := body(f.t, f.get("/certs/web-cert"))
	const marker = `name="csrf" value="`
	i := strings.Index(b, marker)
	if i < 0 {
		f.t.Fatal("no CSRF token on page")
	}
	rest := b[i+len(marker):]
	return rest[:strings.Index(rest, `"`)]
}

func TestRedirectsToLoginWithoutSession(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/", "/certs/web-cert"} {
		resp := f.get(path)
		body(t, resp)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("%s: status=%d location=%q, want 303 /login", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestLoginLogoutFlow(t *testing.T) {
	f := newFixture(t)

	resp := f.login("wrong password")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body(t, resp), "Wrong password") {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}

	// Limiter engaged: an immediate retry is refused with Retry-After.
	resp = f.login(testPassword)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("rate limited attempt = %d, want 429", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("429 must carry Retry-After")
	}
	body(t, resp)

	f.clk.Advance(2 * time.Second)
	f.mustLogin()

	resp = f.get("/")
	b := body(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(b, "web-cert") {
		t.Fatalf("dashboard after login: %d", resp.StatusCode)
	}

	// Cookie attributes.
	u, _ := url.Parse(f.ts.URL)
	var sessionCookie *http.Cookie
	for _, c := range f.client.Jar.Cookies(u) {
		if c.Name == "certfleet_session" {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("no session cookie in jar")
	}

	token := f.csrfToken()
	resp = f.post("/logout", url.Values{"csrf": {token}})
	body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	resp = f.get("/")
	body(t, resp)
	if resp.StatusCode != http.StatusSeeOther {
		t.Error("session must be invalid after logout")
	}
}

func TestSessionCookieFlags(t *testing.T) {
	f := newFixture(t)
	resp := f.login(testPassword)
	body(t, resp)
	var raw string
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "certfleet_session=") {
			raw = sc
		}
	}
	if raw == "" {
		t.Fatal("no Set-Cookie for session")
	}
	if !strings.Contains(raw, "HttpOnly") || !strings.Contains(raw, "SameSite=Strict") {
		t.Errorf("cookie = %q, want HttpOnly and SameSite=Strict", raw)
	}
	// TLS is not enabled in this fixture, so Secure must be absent
	// (Safari/WebKit would otherwise drop it over tunneled 127.0.0.1).
	if strings.Contains(raw, "Secure") {
		t.Errorf("cookie = %q: Secure must only be set when TLS is enabled", raw)
	}
}

func TestSessionFixationRotation(t *testing.T) {
	f := newFixture(t)
	resp := f.login(testPassword)
	body(t, resp)
	first := ""
	for _, c := range resp.Cookies() {
		if c.Name == "certfleet_session" {
			first = c.Value
		}
	}
	resp = f.login(testPassword)
	body(t, resp)
	second := ""
	for _, c := range resp.Cookies() {
		if c.Name == "certfleet_session" {
			second = c.Value
		}
	}
	if first == "" || second == "" || first == second {
		t.Errorf("login must always mint a fresh session token (fixation defense)")
	}
}

func TestSessionExpiry(t *testing.T) {
	f := newFixture(t)
	f.mustLogin()

	t.Run("idle", func(t *testing.T) {
		f.clk.Advance(31 * time.Minute)
		resp := f.get("/")
		body(t, resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Errorf("idle-expired session: %d, want redirect to login", resp.StatusCode)
		}
	})

	t.Run("absolute", func(t *testing.T) {
		f.mustLogin()
		for i := 0; i < 37; i++ { // constant activity past the 12h absolute cap
			f.clk.Advance(20 * time.Minute)
			resp := f.get("/")
			body(t, resp)
			if resp.StatusCode == http.StatusSeeOther {
				if i < 35 {
					t.Fatalf("session died too early at %d*20m", i+1)
				}
				return
			}
		}
		t.Error("session must hit the absolute cap despite activity")
	})
}

func TestCSRFRequired(t *testing.T) {
	f := newFixture(t)
	f.mustLogin()

	tests := []struct {
		name string
		form url.Values
	}{
		{"missing token", url.Values{}},
		{"wrong token", url.Values{"csrf": {"forged"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := f.post("/certs/web-cert/renew", tt.form)
			body(t, resp)
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("status = %d, want 403", resp.StatusCode)
			}
		})
	}

	t.Run("valid token accepted", func(t *testing.T) {
		resp := f.post("/certs/web-cert/renew", url.Values{"csrf": {f.csrfToken()}})
		body(t, resp)
		if resp.StatusCode != http.StatusSeeOther {
			t.Errorf("status = %d, want 303", resp.StatusCode)
		}
	})
}

// postUntilAccepted retries an action while the runner slot is held by a
// previous async operation (renewal rows finish before the deploy phase
// releases the slot).
func (f *fixture) postUntilAccepted(path, token, wantMsg string) {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp := f.post(path, url.Values{"csrf": {token}})
		body(f.t, resp)
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "msg="+wantMsg) {
			return
		}
		if !strings.Contains(loc, "msg=busy") || time.Now().After(deadline) {
			f.t.Fatalf("%s: location %q, want msg=%s", path, loc, wantMsg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForRenewal(t *testing.T, st *store.Store, trigger string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := st.LatestRenewal("web-cert"); err == nil && r.Trigger == trigger && r.FinishedAt != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no finished %q renewal", trigger)
}

func TestActionsIntegration(t *testing.T) {
	f := newFixture(t)
	f.mustLogin()
	token := f.csrfToken()

	resp := f.post("/certs/web-cert/renew", url.Values{"csrf": {token}})
	body(t, resp)
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "msg=renew-queued") {
		t.Fatalf("renew: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	waitForRenewal(t, f.st, "manual")

	// The audit trail entry is visible on the detail page.
	b := body(t, f.get("/certs/web-cert"))
	if !strings.Contains(b, "manual") {
		t.Error("detail page must show the manual renewal")
	}

	t.Run("cooldown", func(t *testing.T) {
		resp := f.post("/certs/web-cert/renew", url.Values{"csrf": {token}})
		body(t, resp)
		if !strings.Contains(resp.Header.Get("Location"), "msg=cooldown") {
			t.Errorf("immediate re-trigger: %s, want cooldown notice", resp.Header.Get("Location"))
		}
	})

	t.Run("redeploy", func(t *testing.T) {
		f.postUntilAccepted("/certs/web-cert/deploy", token, "deploy-queued")
	})

	t.Run("busy", func(t *testing.T) {
		f.clk.Advance(11 * time.Minute)
		block := make(chan struct{})
		f.acme.mu.Lock()
		f.acme.block = block
		f.acme.mu.Unlock()
		// The previous subtest's async redeploy may still hold the slot;
		// retry until this renewal is the one that occupies it.
		f.postUntilAccepted("/certs/web-cert/renew", token, "renew-queued")
		resp = f.post("/certs/web-cert/deploy", url.Values{"csrf": {token}})
		body(t, resp)
		if !strings.Contains(resp.Header.Get("Location"), "msg=busy") {
			t.Errorf("action while busy: %s, want busy notice", resp.Header.Get("Location"))
		}
		close(block)
		f.acme.mu.Lock()
		f.acme.block = nil
		f.acme.mu.Unlock()
		waitForRenewal(t, f.st, "manual")
	})

	t.Run("unknown certificate is 404", func(t *testing.T) {
		resp := f.post("/certs/nosuch/renew", url.Values{"csrf": {token}})
		body(t, resp)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("status = %d, want 404", resp.StatusCode)
		}
	})
}

func TestHealthzUnauthenticated(t *testing.T) {
	f := newFixture(t)
	resp := f.get("/healthz")
	b := body(t, resp)
	if resp.StatusCode != http.StatusOK || b != "ok\n" {
		t.Errorf("healthz = %d %q", resp.StatusCode, b)
	}
}

// TestNoKeyEgressAndHeaders walks every registered route with an
// authenticated session against a store that contains real private keys,
// asserting that no response carries a PEM private-key marker and that
// the full security-header set is present everywhere, with
// Cache-Control: no-store on everything but static assets.
func TestNoKeyEgressAndHeaders(t *testing.T) {
	f := newFixture(t)
	f.mustLogin()
	token := f.csrfToken()

	type probe struct {
		method string
		path   string
		form   url.Values
	}
	// One probe per registered route (plus not-found and error shapes).
	probes := []probe{
		{"GET", "/", nil},
		{"GET", "/certs/web-cert", nil},
		{"GET", "/certs/web-cert?msg=busy", nil},
		{"GET", "/certs/nosuch", nil},
		{"GET", "/login", nil},
		{"GET", "/healthz", nil},
		{"GET", "/static/style.css", nil},
		{"GET", "/static/refresh.js", nil},
		{"GET", "/nosuchroute", nil},
		{"POST", "/certs/web-cert/deploy", url.Values{"csrf": {token}}},
		{"POST", "/certs/web-cert/renew", url.Values{"csrf": {token}}},
		{"POST", "/certs/web-cert/renew", url.Values{"csrf": {"forged"}}},
		{"POST", "/login", url.Values{"password": {"wrong"}}},
		// logout last: it ends the session.
		{"POST", "/logout", url.Values{"csrf": {token}}},
	}

	wantHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	}

	for _, p := range probes {
		name := p.method + " " + p.path
		var resp *http.Response
		if p.method == "GET" {
			resp = f.get(p.path)
		} else {
			resp = f.post(p.path, p.form)
		}
		b := body(t, resp)

		if strings.Contains(b, "PRIVATE KEY") {
			t.Errorf("%s: response contains a private-key PEM marker", name)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP = %q", name, csp)
		}
		for h, want := range wantHeaders {
			if got := resp.Header.Get(h); got != want {
				t.Errorf("%s: %s = %q, want %q", name, h, got, want)
			}
		}
		cc := resp.Header.Get("Cache-Control")
		if strings.HasPrefix(p.path, "/static/") {
			if !strings.Contains(cc, "max-age") {
				t.Errorf("%s: Cache-Control = %q, want cacheable static asset", name, cc)
			}
		} else if cc != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, cc)
		}
	}
}

func TestNewServerRefusals(t *testing.T) {
	hash, _ := web.HashPassword([]byte("pw"))
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	views := web.NewViews(nil, nil)

	tests := []struct {
		name    string
		cfg     config.Web
		wantErr string
	}{
		{
			name:    "no password hash",
			cfg:     config.Web{Listen: "127.0.0.1:0"},
			wantErr: "password_hash",
		},
		{
			name:    "non-loopback without tls",
			cfg:     config.Web{Listen: "0.0.0.0:9663", PasswordHash: hash},
			wantErr: "non-loopback",
		},
		{
			name:    "bad listen",
			cfg:     config.Web{Listen: "nonsense", PasswordHash: hash},
			wantErr: "listen",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.SessionIdle = config.Duration(time.Minute)
			cfg.SessionMax = config.Duration(time.Hour)
			_, err := web.NewServer(&cfg, views, nil, log)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("NewServer = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}
