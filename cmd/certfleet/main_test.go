package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = run(args, &out, &errBuf)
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
