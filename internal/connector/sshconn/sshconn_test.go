package sshconn

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/testkit"
)

type testServer struct {
	addr    string
	hostPub ssh.PublicKey

	mu       sync.Mutex
	execCmds []string
}

func (s *testServer) execLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execCmds...)
}

// startServer runs a minimal SSH server with SFTP subsystem and exec
// support on 127.0.0.1, accepting only clientPub for auth.
func startServer(t *testing.T, clientPub ssh.PublicKey) *testServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	srv := &testServer{hostPub: hostSigner.PublicKey()}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(clientPub.Marshal()) {
				return nil, fmt.Errorf("unknown public key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv.addr = ln.Addr().String()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handle(conn, cfg)
		}
	}()
	return srv
}

func (s *testServer) handle(conn net.Conn, cfg *ssh.ServerConfig) {
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, chReqs)
	}
}

func (s *testServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			var payload struct{ Name string }
			ssh.Unmarshal(req.Payload, &payload)
			if payload.Name != "sftp" {
				req.Reply(false, nil)
				continue
			}
			req.Reply(true, nil)
			server, err := sftp.NewServer(ch)
			if err != nil {
				return
			}
			server.Serve()
			return
		case "exec":
			var payload struct{ Command string }
			ssh.Unmarshal(req.Payload, &payload)
			s.mu.Lock()
			s.execCmds = append(s.execCmds, payload.Command)
			s.mu.Unlock()
			req.Reply(true, nil)
			status := uint32(0)
			if strings.Contains(payload.Command, "fail") {
				ch.Write([]byte("simulated failure\n"))
				status = 1
			}
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			return
		default:
			req.Reply(false, nil)
		}
	}
}

// clientKey generates a client key pair and writes the private key to a
// file, returning its path and public key.
func clientKey(t *testing.T) (keyFile string, pub ssh.PublicKey) {
	t.Helper()
	cpub, cpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(cpriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(cpub)
	if err != nil {
		t.Fatal(err)
	}
	return keyFile, sshPub
}

func knownHostsFile(t *testing.T, addr string, key ssh.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{addr}, key) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testMaterial(t *testing.T) connector.Material {
	t.Helper()
	certPEM, keyPEM, _ := testkit.SelfSigned(t, "example.com")
	m, err := connector.NewMaterial(certPEM, nil, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func targetYAML(t *testing.T, srv *testServer, keyFile, knownHosts, hostKey, deployDir, reload string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`
connector: ssh
host: %s
port: %s
user: certdeploy
key_file: %s
files:
  fullchain: %s/full.pem
  key: %s/key.pem
`, host, port, keyFile, deployDir, deployDir)
	if knownHosts != "" {
		cfg += "known_hosts: " + knownHosts + "\n"
	}
	if hostKey != "" {
		cfg += "host_key: \"" + hostKey + "\"\n"
	}
	if reload != "" {
		cfg += "reload: \"" + reload + "\"\n"
	}
	return cfg
}

func TestDeployOverSFTP(t *testing.T) {
	keyFile, clientPub := clientKey(t)
	srv := startServer(t, clientPub)
	kh := knownHostsFile(t, srv.addr, srv.hostPub)
	deployDir := t.TempDir()

	c, err := New([]byte(targetYAML(t, srv, keyFile, kh, "", deployDir, "systemctl reload haproxy")))
	if err != nil {
		t.Fatal(err)
	}
	m := testMaterial(t)
	if err := c.Deploy(context.Background(), m); err != nil {
		t.Fatal(err)
	}

	full, err := os.ReadFile(filepath.Join(deployDir, "full.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(full) != string(m.FullChainPEM()) {
		t.Error("fullchain content mismatch")
	}
	keyData, err := os.ReadFile(filepath.Join(deployDir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(keyData) != string(m.KeyPEM) {
		t.Error("key content mismatch")
	}
	fi, _ := os.Stat(filepath.Join(deployDir, "key.pem"))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("remote key mode = %o, want 0600", fi.Mode().Perm())
	}
	if cmds := srv.execLog(); len(cmds) != 1 || cmds[0] != "systemctl reload haproxy" {
		t.Errorf("exec log = %v, want the reload command once", cmds)
	}

	if err := c.Deploy(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if cmds := srv.execLog(); len(cmds) != 1 {
		t.Errorf("redeploy of identical content ran reload again: %v", cmds)
	}
}

func TestDeployRemoteReloadFailure(t *testing.T) {
	keyFile, clientPub := clientKey(t)
	srv := startServer(t, clientPub)
	kh := knownHostsFile(t, srv.addr, srv.hostPub)

	c, err := New([]byte(targetYAML(t, srv, keyFile, kh, "", t.TempDir(), "fail-this")))
	if err != nil {
		t.Fatal(err)
	}
	err = c.Deploy(context.Background(), testMaterial(t))
	if err == nil {
		t.Fatal("expected remote reload failure")
	}
	if !strings.Contains(err.Error(), "remote reload") || !strings.Contains(err.Error(), "simulated failure") {
		t.Errorf("error = %v", err)
	}
}

func TestHostKeyMismatchRefused(t *testing.T) {
	keyFile, clientPub := clientKey(t)
	srv := startServer(t, clientPub)

	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongSigner, _ := ssh.NewSignerFromKey(wrongPriv)
	kh := knownHostsFile(t, srv.addr, wrongSigner.PublicKey())

	c, err := New([]byte(targetYAML(t, srv, keyFile, kh, "", t.TempDir(), "")))
	if err != nil {
		t.Fatal(err)
	}
	err = c.Deploy(context.Background(), testMaterial(t))
	if err == nil {
		t.Fatal("connection with mismatching host key must be refused")
	}
	if !strings.Contains(err.Error(), "ssh handshake") {
		t.Errorf("error = %v", err)
	}
}

func TestPinnedHostKey(t *testing.T) {
	keyFile, clientPub := clientKey(t)
	srv := startServer(t, clientPub)
	deployDir := t.TempDir()

	pin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.hostPub)))
	c, err := New([]byte(targetYAML(t, srv, keyFile, "", pin, deployDir, "")))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Deploy(context.Background(), testMaterial(t)); err != nil {
		t.Fatalf("deploy with correct pinned host key: %v", err)
	}

	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)
	wrongPin := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherSigner.PublicKey())))
	c2, err := New([]byte(targetYAML(t, srv, keyFile, "", wrongPin, deployDir, "")))
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Deploy(context.Background(), testMaterial(t)); err == nil {
		t.Fatal("connection with wrong pinned host key must be refused")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	base := `
connector: ssh
host: lb1.internal
user: certdeploy
key_file: /etc/certfleet/id_ed25519
known_hosts: /etc/certfleet/known_hosts
files: {key: /etc/haproxy/key.pem}
`
	tests := []struct {
		name    string
		mutate  func(string) string
		wantErr string
	}{
		{"missing host", func(s string) string { return strings.Replace(s, "host: lb1.internal\n", "", 1) }, "host is required"},
		{"missing user", func(s string) string { return strings.Replace(s, "user: certdeploy\n", "", 1) }, "user is required"},
		{"missing key_file", func(s string) string { return strings.Replace(s, "key_file: /etc/certfleet/id_ed25519\n", "", 1) }, "key_file is required"},
		{
			"no host verification source",
			func(s string) string { return strings.Replace(s, "known_hosts: /etc/certfleet/known_hosts\n", "", 1) },
			"host key verification cannot be disabled",
		},
		{"bad pinned key", func(s string) string { return s + "host_key: not-a-key\n" }, "host_key is not a valid public key"},
		{"bad files role", func(s string) string { return strings.Replace(s, "{key:", "{secret:", 1) }, "unknown files key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New([]byte(tt.mutate(base)))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("New() error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}
