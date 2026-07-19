// Package sshconn deploys certificate material to a remote host over
// SFTP and runs a remote reload command. Authentication is by private key
// only. Host key verification is strict and mandatory: a pinned host key
// or a known_hosts entry must match, otherwise the connection is refused.
// There is deliberately no way to disable verification.
package sshconn

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/connector"
	"github.com/feuerlord2/certfleet/internal/verify"
)

const (
	defaultPort          = 22
	defaultDialTimeout   = 30 * time.Second
	defaultReloadTimeout = time.Minute
)

func init() {
	connector.Register("ssh", New)
}

type targetConfig struct {
	Connector     string            `yaml:"connector"`
	Name          string            `yaml:"name"`
	Host          string            `yaml:"host"`
	Port          int               `yaml:"port"`
	User          string            `yaml:"user"`
	KeyFile       string            `yaml:"key_file"`
	KnownHosts    string            `yaml:"known_hosts"`
	HostKey       string            `yaml:"host_key"`
	Files         map[string]string `yaml:"files"`
	CertMode      string            `yaml:"cert_mode"`
	KeyMode       string            `yaml:"key_mode"`
	Reload        string            `yaml:"reload"`
	DialTimeout   config.Duration   `yaml:"dial_timeout"`
	ReloadTimeout config.Duration   `yaml:"reload_timeout"`
	Verify        config.Verify     `yaml:"verify"`
}

type SSH struct {
	cfg       targetConfig
	certMode  os.FileMode
	keyMode   os.FileMode
	hostKeyCb ssh.HostKeyCallback
}

func New(targetCfg []byte) (connector.Connector, error) {
	var cfg targetConfig
	if err := yaml.UnmarshalWithOptions(targetCfg, &cfg, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("ssh connector config: %w", err)
	}
	if cfg.Host == "" {
		return nil, fmt.Errorf("ssh connector: host is required")
	}
	if cfg.User == "" {
		return nil, fmt.Errorf("ssh connector: user is required")
	}
	if cfg.KeyFile == "" {
		return nil, fmt.Errorf("ssh connector: key_file is required (key-based authentication only)")
	}
	if err := connector.ValidateFileRoles(cfg.Files); err != nil {
		return nil, fmt.Errorf("ssh connector: %w", err)
	}
	certMode, err := connector.ParseMode(cfg.CertMode, 0o644)
	if err != nil {
		return nil, fmt.Errorf("ssh connector: cert_mode: %w", err)
	}
	keyMode, err := connector.ParseMode(cfg.KeyMode, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ssh connector: key_mode: %w", err)
	}
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = config.Duration(defaultDialTimeout)
	}
	if cfg.ReloadTimeout == 0 {
		cfg.ReloadTimeout = config.Duration(defaultReloadTimeout)
	}

	cb, err := hostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}
	return &SSH{cfg: cfg, certMode: certMode, keyMode: keyMode, hostKeyCb: cb}, nil
}

// hostKeyCallback builds the strict verification callback. A pinned
// host_key takes precedence; otherwise known_hosts is used. Configuring
// neither is an error - never trust-on-first-use.
func hostKeyCallback(cfg targetConfig) (ssh.HostKeyCallback, error) {
	if cfg.HostKey != "" {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
		if err != nil {
			return nil, fmt.Errorf("ssh connector: host_key is not a valid public key in authorized_keys format: %w", err)
		}
		return ssh.FixedHostKey(key), nil
	}
	if cfg.KnownHosts != "" {
		cb, err := knownhosts.New(cfg.KnownHosts)
		if err != nil {
			return nil, fmt.Errorf("ssh connector: known_hosts %s: %w", cfg.KnownHosts, err)
		}
		return cb, nil
	}
	return nil, fmt.Errorf("ssh connector: either host_key or known_hosts is required; host key verification cannot be disabled")
}

func (s *SSH) Name() string { return "ssh" }

func (s *SSH) address() string {
	return net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
}

func (s *SSH) dial(ctx context.Context) (*ssh.Client, error) {
	keyPEM, err := os.ReadFile(s.cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("reading ssh key %s: %w", s.cfg.KeyFile, err)
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parsing ssh key %s: %w", s.cfg.KeyFile, err)
	}
	clientCfg := &ssh.ClientConfig{
		User:            s.cfg.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: s.hostKeyCb,
		Timeout:         s.cfg.DialTimeout.Std(),
	}
	dialer := &net.Dialer{Timeout: s.cfg.DialTimeout.Std()}
	conn, err := dialer.DialContext(ctx, "tcp", s.address())
	if err != nil {
		return nil, fmt.Errorf("dialing %s: %w", s.address(), err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, s.address(), clientCfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake with %s: %w", s.address(), err)
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}

// Deploy copies the configured files to the remote host atomically
// (temp file + rename) and runs the reload command. If every remote file
// already has the desired content, writes and reload are skipped.
func (s *SSH) Deploy(ctx context.Context, m connector.Material) error {
	client, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()

	ftp, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("opening sftp session on %s: %w", s.address(), err)
	}
	defer ftp.Close()

	files := connector.PlanFiles(s.cfg.Files, m, s.certMode, s.keyMode)

	current := true
	for _, f := range files {
		existing, err := readRemote(ftp, f.Path)
		if err != nil || !bytes.Equal(existing, f.Content) {
			current = false
			break
		}
	}
	if current {
		for _, f := range files {
			if fi, err := ftp.Stat(f.Path); err == nil && fi.Mode().Perm() != f.Mode.Perm() {
				if err := ftp.Chmod(f.Path, f.Mode); err != nil {
					return fmt.Errorf("fixing mode of %s on %s: %w", f.Path, s.address(), err)
				}
			}
		}
		return nil
	}

	for _, f := range files {
		if err := writeRemoteAtomic(ftp, f.Path, f.Content, f.Mode); err != nil {
			return fmt.Errorf("writing %s on %s: %w", f.Path, s.address(), err)
		}
	}
	return s.reload(ctx, client)
}

func readRemote(ftp *sftp.Client, path string) ([]byte, error) {
	f, err := ftp.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func writeRemoteAtomic(ftp *sftp.Client, dst string, content []byte, mode os.FileMode) error {
	dir := path.Dir(dst)
	if err := ftp.MkdirAll(dir); err != nil {
		return err
	}
	suffix := make([]byte, 4)
	rand.Read(suffix)
	tmp := path.Join(dir, "."+path.Base(dst)+".tmp"+hex.EncodeToString(suffix))

	f, err := ftp.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_EXCL)
	if err != nil {
		return err
	}
	cleanup := func() {
		f.Close()
		ftp.Remove(tmp)
	}
	// Restrict the temp file before writing key material: the server-side
	// create mode depends on the remote umask.
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(content); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	// Best effort: the fsync@openssh.com extension is not universal.
	f.Sync()
	if err := f.Close(); err != nil {
		ftp.Remove(tmp)
		return err
	}
	if err := ftp.PosixRename(tmp, dst); err != nil {
		if renameErr := ftp.Rename(tmp, dst); renameErr != nil {
			ftp.Remove(tmp)
			return fmt.Errorf("rename %s -> %s: %w", tmp, dst, err)
		}
	}
	return nil
}

func (s *SSH) reload(ctx context.Context, client *ssh.Client) error {
	if s.cfg.Reload == "" {
		return nil
	}
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("opening ssh session on %s: %w", s.address(), err)
	}
	defer session.Close()

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := session.CombinedOutput(s.cfg.Reload)
		done <- result{out, err}
	}()

	timer := time.NewTimer(s.cfg.ReloadTimeout.Std())
	defer timer.Stop()
	select {
	case r := <-done:
		if r.err != nil {
			return fmt.Errorf("remote reload on %s failed: %w: %s", s.address(), r.err, tail(r.out, 512))
		}
		return nil
	case <-timer.C:
		session.Close()
		return fmt.Errorf("remote reload on %s timed out after %v", s.address(), s.cfg.ReloadTimeout.Std())
	case <-ctx.Done():
		session.Close()
		return ctx.Err()
	}
}

func tail(b []byte, n int) []byte {
	if len(b) <= n {
		return bytes.TrimSpace(b)
	}
	return bytes.TrimSpace(b[len(b)-n:])
}

func (s *SSH) Verify(ctx context.Context, m connector.Material) error {
	if s.cfg.Verify.Address == "" {
		return nil
	}
	return verify.Probe(ctx, verify.ParamsFor(s.cfg.Verify, m.Leaf), m.Leaf)
}
