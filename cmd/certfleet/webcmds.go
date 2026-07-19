package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/feuerlord2/certfleet/internal/web"
)

// cmdHashPassword reads the admin password from the terminal (hidden
// input, with confirmation) or from piped stdin for automation - never
// from argv, where it would land in shell history and the process list.
func (a *app) cmdHashPassword(args []string) int {
	fs := a.flagSet("hash-password")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if len(fs.Args()) > 0 {
		return a.fail(usageError{fmt.Errorf("hash-password reads the password from the terminal, not from arguments")})
	}

	var password []byte
	if f, ok := a.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		fmt.Fprint(a.stderr, "Password: ")
		pw1, err := term.ReadPassword(fd)
		fmt.Fprintln(a.stderr)
		if err != nil {
			return a.fail(err)
		}
		fmt.Fprint(a.stderr, "Repeat: ")
		pw2, err := term.ReadPassword(fd)
		fmt.Fprintln(a.stderr)
		if err != nil {
			return a.fail(err)
		}
		if !bytes.Equal(pw1, pw2) {
			return a.fail(fmt.Errorf("passwords do not match"))
		}
		password = pw1
	} else {
		line, err := bufio.NewReader(a.stdin).ReadString('\n')
		if err != nil && line == "" {
			return a.fail(fmt.Errorf("reading password from stdin: %w", err))
		}
		password = []byte(strings.TrimRight(line, "\r\n"))
	}

	if len(password) < 8 {
		return a.fail(usageError{fmt.Errorf("password must be at least 8 characters")})
	}
	hash, err := web.HashPassword(password)
	if err != nil {
		return a.fail(err)
	}
	fmt.Fprintln(a.stdout, hash)
	fmt.Fprintln(a.stderr, "put this under web.password_hash in the config")
	return exitOK
}

// cmdWebCert generates a self-signed bootstrap pair for the web UI
// listener.
func (a *app) cmdWebCert(args []string) int {
	fs := a.flagSet("web-cert")
	var (
		certPath = fs.String("cert", "/etc/certfleet/ui.pem", "output path for the certificate")
		keyPath  = fs.String("key", "/etc/certfleet/ui.key", "output path for the private key")
		hosts    = fs.String("hosts", "localhost,127.0.0.1,::1", "comma-separated DNS names and IPs")
		days     = fs.Int("days", 730, "validity in days")
	)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}
	for _, p := range []string{*certPath, *keyPath} {
		if _, err := os.Stat(p); err == nil {
			return a.fail(fmt.Errorf("%s already exists, not overwriting", p))
		}
	}

	var hostList []string
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hostList = append(hostList, h)
		}
	}
	certPEM, keyPEM, err := web.GenerateSelfSigned(hostList, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return a.fail(err)
	}

	if err := writeExclusive(*keyPath, keyPEM, 0o600); err != nil {
		return a.fail(err)
	}
	if err := writeExclusive(*certPath, certPEM, 0o644); err != nil {
		os.Remove(*keyPath)
		return a.fail(err)
	}
	fmt.Fprintf(a.stdout, "wrote %s and %s (self-signed, %d days)\n", *certPath, *keyPath, *days)
	fmt.Fprintf(a.stdout, "configure them under web.tls; replace with a certfleet-managed certificate when possible\n")
	return exitOK
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}
