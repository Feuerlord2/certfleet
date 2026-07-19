package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/feuerlord2/certfleet/internal/web"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runCLIStdin(t, "", args...)
}

func runCLIStdin(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = run(strings.NewReader(stdin), args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestUsageAndUnknownCommand(t *testing.T) {
	code, _, stderr := runCLI(t)
	if code != exitUsage || !strings.Contains(stderr, "usage: certfleet") {
		t.Errorf("no args: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI(t, "frobnicate")
	if code != exitUsage || !strings.Contains(stderr, "unknown command") {
		t.Errorf("unknown command: code=%d stderr=%q", code, stderr)
	}
	code, stdout, _ := runCLI(t, "help")
	if code != exitOK || !strings.Contains(stdout, "daemon") {
		t.Errorf("help: code=%d stdout=%q", code, stdout)
	}
}

func TestInitAddIssueFlow(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "certfleet.yaml")

	code, stdout, stderr := runCLI(t, "init", "-config", cfgPath)
	if code != exitOK {
		t.Fatalf("init: code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "created "+cfgPath) {
		t.Errorf("init stdout = %q", stdout)
	}

	// The template's state path points at /var/lib; rewrite it into the
	// temp dir so the test stays hermetic.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.db")
	data = bytes.Replace(data, []byte("state: /var/lib/certfleet/state.db"), []byte("state: "+statePath), 1)
	if err := os.WriteFile(cfgPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	// Re-running init keeps the existing config.
	code, stdout, _ = runCLI(t, "init", "-config", cfgPath)
	if code != exitOK || !strings.Contains(stdout, "kept existing") {
		t.Fatalf("re-init: code=%d stdout=%q", code, stdout)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state database not created: %v", err)
	}

	// add requires its flags.
	code, _, stderr = runCLI(t, "add", "-config", cfgPath)
	if code != exitUsage || !strings.Contains(stderr, "requires -name") {
		t.Errorf("add without flags: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI(t, "add", "-config", cfgPath,
		"-name", "web", "-ca", "letsencrypt", "-domains", "example.com,www.example.com")
	if code != exitUsage || !strings.Contains(stderr, "requires -dns") {
		t.Errorf("dns-01 without -dns: code=%d stderr=%q", code, stderr)
	}

	code, stdout, stderr = runCLI(t, "add", "-config", cfgPath,
		"-name", "web", "-ca", "letsencrypt", "-domains", "example.com,www.example.com",
		"-challenge", "http-01")
	if code != exitOK {
		t.Fatalf("add: code=%d stderr=%s", code, stderr)
	}
	dropin := filepath.Join(dir, "certs.d", "web.yaml")
	if !strings.Contains(stdout, dropin) {
		t.Errorf("add stdout = %q, want dropin path", stdout)
	}
	content, err := os.ReadFile(dropin)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"name: web", "ca: letsencrypt", "example.com", "http-01"} {
		if !strings.Contains(string(content), want) {
			t.Errorf("dropin missing %q:\n%s", want, content)
		}
	}

	// Overwriting an existing definition is refused.
	code, _, stderr = runCLI(t, "add", "-config", cfgPath,
		"-name", "web", "-ca", "letsencrypt", "-domains", "example.com", "-challenge", "http-01")
	if code != exitFailure || !strings.Contains(stderr, "not overwriting") {
		t.Errorf("duplicate add: code=%d stderr=%q", code, stderr)
	}

	// Status sees the new certificate as unissued and exits 1.
	code, stdout, stderr = runCLI(t, "status", "-config", cfgPath)
	if code != exitFailure {
		t.Fatalf("status: code=%d, want 1 for unissued cert; stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "web") || !strings.Contains(stdout, "not issued") {
		t.Errorf("status stdout = %q", stdout)
	}

	// Deploy without issuance fails cleanly.
	code, _, stderr = runCLI(t, "deploy", "-config", cfgPath, "web")
	if code != exitFailure || !strings.Contains(stderr, "not issued yet") {
		t.Errorf("deploy unissued: code=%d stderr=%q", code, stderr)
	}
}

func TestHashPassword(t *testing.T) {
	code, stdout, stderr := runCLIStdin(t, "correct horse battery staple\n", "hash-password")
	if code != exitOK {
		t.Fatalf("hash-password: code=%d stderr=%s", code, stderr)
	}
	hash := strings.TrimSpace(stdout)
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("output = %q, want argon2id PHC string", hash)
	}
	if !web.VerifyPassword(hash, []byte("correct horse battery staple")) {
		t.Error("emitted hash must verify the password")
	}

	code, _, stderr = runCLIStdin(t, "short\n", "hash-password")
	if code != exitUsage || !strings.Contains(stderr, "at least 8 characters") {
		t.Errorf("short password: code=%d stderr=%q", code, stderr)
	}

	code, _, stderr = runCLIStdin(t, "longenough\n", "hash-password", "not-allowed")
	if code != exitUsage || !strings.Contains(stderr, "not from arguments") {
		t.Errorf("argv password: code=%d stderr=%q", code, stderr)
	}
}

func TestWebCert(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ui.pem")
	keyPath := filepath.Join(dir, "ui.key")

	code, stdout, stderr := runCLI(t, "web-cert", "-cert", certPath, "-key", keyPath,
		"-hosts", "certs.internal,127.0.0.1")
	if code != exitOK {
		t.Fatalf("web-cert: code=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, certPath) {
		t.Errorf("stdout = %q", stdout)
	}

	ki, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if ki.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %o, want 0600", ki.Mode().Perm())
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cert is not PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "certs.internal" || len(leaf.IPAddresses) != 1 {
		t.Errorf("SANs = %v %v", leaf.DNSNames, leaf.IPAddresses)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Errorf("pair must load as a TLS keypair: %v", err)
	}

	code, _, stderr = runCLI(t, "web-cert", "-cert", certPath, "-key", keyPath)
	if code != exitFailure || !strings.Contains(stderr, "not overwriting") {
		t.Errorf("overwrite refusal: code=%d stderr=%q", code, stderr)
	}
}

func TestConfigErrorsExitTwo(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "certfleet.yaml")
	if err := os.WriteFile(cfgPath, []byte("acme:\n  - name: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "renew", "-config", cfgPath)
	if code != exitUsage {
		t.Errorf("invalid config: code=%d stderr=%q, want exit 2", code, stderr)
	}

	code, _, _ = runCLI(t, "renew", "-config", filepath.Join(dir, "missing.yaml"))
	if code != exitUsage {
		t.Errorf("missing config: code=%d, want exit 2", code)
	}
}
