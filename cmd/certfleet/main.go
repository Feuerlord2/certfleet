// Command certfleet obtains certificates via ACME and deploys them to
// systems that cannot renew themselves.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/feuerlord2/certfleet/internal/config"
	_ "github.com/feuerlord2/certfleet/internal/connector/local"
	_ "github.com/feuerlord2/certfleet/internal/connector/sshconn"
	"github.com/feuerlord2/certfleet/internal/engine"
	"github.com/feuerlord2/certfleet/internal/lockfile"
	"github.com/feuerlord2/certfleet/internal/store"
	"github.com/feuerlord2/certfleet/internal/web"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

func main() {
	os.Exit(run(os.Stdin, os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `usage: certfleet <command> [flags]

commands:
  init           create the config skeleton and state database
  add            scaffold a certificate definition in certs.d/
  issue          obtain configured certificates that are not issued yet, then deploy
  renew          renew due certificates and converge deployments (cron-friendly)
  deploy         push stored certificates to their targets without contacting the CA
  status         show certificate and deployment state (exit 1 if unhealthy)
  daemon         run the renewal loop (and the web UI when configured) until SIGTERM
  hash-password  generate the argon2id hash for web.password_hash
  web-cert       generate a self-signed bootstrap certificate for the web UI

common flags (each command):
  -config path   config file (default ` + config.DefaultPath + `)
  -log-json      structured JSON logs instead of text
  -log-level     debug, info, warn, or error (default info)

exit codes: 0 success or nothing to do, 1 operation failed, 2 usage/config error
`

func run(stdin io.Reader, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
	a := &app{stdin: stdin, stdout: stdout, stderr: stderr}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "init":
		return a.cmdInit(rest)
	case "add":
		return a.cmdAdd(rest)
	case "issue":
		return a.withEngine("issue", rest, true, func(ctx context.Context, e *engine.Engine, names []string) error {
			return e.Issue(ctx, names)
		})
	case "renew":
		return a.withEngine("renew", rest, true, func(ctx context.Context, e *engine.Engine, names []string) error {
			if len(names) > 0 {
				return fmt.Errorf("renew takes no arguments; it processes every due certificate")
			}
			return e.RunPass(ctx)
		})
	case "deploy":
		return a.withEngine("deploy", rest, true, func(ctx context.Context, e *engine.Engine, names []string) error {
			return e.Deploy(ctx, names)
		})
	case "status":
		return a.cmdStatus(rest)
	case "daemon":
		return a.cmdDaemon(rest)
	case "hash-password":
		return a.cmdHashPassword(rest)
	case "web-cert":
		return a.cmdWebCert(rest)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return exitOK
	default:
		fmt.Fprintf(stderr, "certfleet: unknown command %q\n\n", cmd)
		fmt.Fprint(stderr, usageText)
		return exitUsage
	}
}

type app struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer

	cfgPath  string
	logJSON  bool
	logLevel string
	log      *slog.Logger
}

func (a *app) flagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.StringVar(&a.cfgPath, "config", config.DefaultPath, "path to certfleet.yaml")
	fs.BoolVar(&a.logJSON, "log-json", false, "log JSON to stderr")
	fs.StringVar(&a.logLevel, "log-level", "info", "debug, info, warn, or error")
	return fs
}

func (a *app) setupLogger() error {
	var level slog.Level
	if err := level.UnmarshalText([]byte(a.logLevel)); err != nil {
		return fmt.Errorf("invalid -log-level %q", a.logLevel)
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if a.logJSON {
		h = slog.NewJSONHandler(a.stderr, opts)
	} else {
		h = slog.NewTextHandler(a.stderr, opts)
	}
	a.log = slog.New(h)
	return nil
}

// open loads config, opens the store, and (optionally) takes the process
// lock. The returned cleanup is safe to call once.
func (a *app) open(lock bool) (*config.Config, *store.Store, func(), error) {
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		return nil, nil, nil, usageError{err}
	}
	var l *lockfile.Lock
	if lock {
		if l, err = lockfile.Acquire(cfg.LockPath()); err != nil {
			return nil, nil, nil, err
		}
	}
	st, err := store.Open(cfg.State)
	if err != nil {
		if l != nil {
			l.Release()
		}
		return nil, nil, nil, err
	}
	cleanup := func() {
		st.Close()
		if l != nil {
			l.Release()
		}
	}
	return cfg, st, cleanup, nil
}

// usageError marks failures that should exit 2 instead of 1.
type usageError struct{ error }

func (a *app) fail(err error) int {
	if ue, ok := err.(usageError); ok {
		fmt.Fprintf(a.stderr, "certfleet: %v\n", ue.error)
		return exitUsage
	}
	fmt.Fprintf(a.stderr, "certfleet: %v\n", err)
	return exitFailure
}

func (a *app) withEngine(name string, args []string, lock bool, fn func(context.Context, *engine.Engine, []string) error) int {
	fs := a.flagSet(name)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}
	cfg, st, cleanup, err := a.open(lock)
	if err != nil {
		return a.fail(err)
	}
	defer cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := fn(ctx, engine.New(cfg, st, a.log), fs.Args()); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// cmdDaemon runs the renewal loop and, when configured, the web UI. Both
// share the signal context; a web server failure (e.g. bind error) brings
// the daemon down rather than leaving it silently UI-less.
func (a *app) cmdDaemon(args []string) int {
	fs := a.flagSet("daemon")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}
	if len(fs.Args()) > 0 {
		return a.fail(usageError{fmt.Errorf("daemon takes no arguments")})
	}
	cfg, st, cleanup, err := a.open(true)
	if err != nil {
		return a.fail(err)
	}
	defer cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	eng := engine.New(cfg, st, a.log)
	var cooldown time.Duration
	if cfg.Web != nil {
		cooldown = cfg.Web.RenewCooldown.Std()
	}
	runner := engine.NewRunner(eng, cooldown)

	if cfg.Web == nil {
		if err := runner.Daemon(runCtx); err != nil {
			return a.fail(err)
		}
		return exitOK
	}

	srv, err := web.NewServer(cfg.Web, web.NewViews(eng, st), runner, a.log)
	if err != nil {
		return a.fail(err)
	}

	errCh := make(chan error, 2)
	go func() { errCh <- srv.ListenAndServe(runCtx) }()
	go func() { errCh <- runner.Daemon(runCtx) }()

	first := <-errCh
	cancel()
	second := <-errCh
	if err := errors.Join(first, second); err != nil {
		return a.fail(err)
	}
	return exitOK
}
