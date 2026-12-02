// Command quack reports whether a TLS endpoint negotiates a post-quantum key
// exchange (ML-KEM, alone or in a hybrid with a classical group)
//
// Usage:
//
//	quack [flags] target...
//
// A target may be a URL, a host, a host:port, or an IP address; the port
// defaults to 443 (run quack -h for the flags)
package main

import (
	"context"
	"flag"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
	"github.com/bschaatsbergen/quack/internal/view"
)

const usage = `usage: quack [flags] target...

Checks whether each target negotiates a post-quantum TLS key exchange.
A target is a URL, host, host:port, or IP (port defaults to 443).

flags:
  -k            skip certificate verification (needed for most bare IPs)
  -t duration   per-handshake timeout (default 5s)
  -json         print everything as JSON lines
  -debug        log every step of each check to stderr
  -version      print the version and exit
  -h, -help     show this help

Flags may appear before or after targets; -- ends flag parsing.

exit status:
  0  every target is PQC
  1  at least one target is not PQC
  2  at least one target could not be checked
`

// version is set at release time with -ldflags "-X main.version=..."
var version = "dev"

// buildVersion reports the release version, or the module version when
// installed with go install
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// config is the parsed command line
type config struct {
	probe.Options
	json    bool
	debug   bool
	help    bool
	version bool
	targets []string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args)
	kind := view.Human
	// On a parse error the flag set may have stopped before -json; look for
	// it directly so the error is JSON too
	if cfg.json || (err != nil && slices.ContainsFunc(args, isJSONFlag)) {
		kind = view.JSON
	}
	v := view.New(kind, stdout, stderr)

	switch {
	case err != nil:
		v.Error(err)
		return 2
	case cfg.help:
		v.Help(usage)
		return 0
	case cfg.version:
		v.Version(buildVersion())
		return 0
	case len(cfg.targets) == 0:
		// Same help as -h, but a non-zero exit so an empty target list in a
		// script is not mistaken for "all PQC"
		v.Help(usage)
		return 2
	case len(cfg.targets) == 1 && cfg.targets[0] == "quack":
		// A host literally named quack can still be checked as quack:443
		v.Quack()
		return 0
	}

	log := v.Logger(cfg.debug)
	log.Debug("starting", "version", buildVersion(), "go", runtime.Version(),
		"targets", cfg.targets, "timeout", cfg.Timeout, "insecure", cfg.Insecure, "json", cfg.json)

	results := make([]probe.Result, len(cfg.targets))
	var wg sync.WaitGroup
	for i, target := range cfg.targets {
		opts := cfg.Options
		opts.Log = log.With("target", target)
		wg.Go(func() { results[i] = probe.Check(ctx, target, opts) })
	}
	wg.Wait()

	code := 0
	for _, r := range results {
		v.Result(r)
		switch r.Verdict {
		case probe.NotPQC:
			code = max(code, 1)
		case probe.Error:
			code = 2
		}
	}
	return code
}

func isJSONFlag(arg string) bool {
	switch arg {
	case "-json", "--json", "-json=true", "--json=true":
		return true
	}
	return false
}

func newFlagSet(cfg *config) *flag.FlagSet {
	fs := flag.NewFlagSet("quack", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the view prints usage and errors
	fs.BoolVar(&cfg.Insecure, "k", false, "")
	fs.DurationVar(&cfg.Timeout, "t", 5*time.Second, "")
	fs.BoolVar(&cfg.json, "json", false, "")
	fs.BoolVar(&cfg.debug, "debug", false, "")
	fs.BoolVar(&cfg.version, "version", false, "")
	fs.BoolVar(&cfg.help, "h", false, "")
	fs.BoolVar(&cfg.help, "help", false, "")
	return fs
}

// parseArgs parses flags anywhere on the command line, not only before the
// first target, so "quack example.com -k" works; a "--" ends flag parsing
func parseArgs(args []string) (config, error) {
	var cfg config
	fs := newFlagSet(&cfg)
	for {
		if err := fs.Parse(args); err != nil {
			return cfg, err
		}
		rest := fs.Args()
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			cfg.targets = append(cfg.targets, rest...)
			return cfg, nil
		}
		if len(rest) == 0 {
			return cfg, nil
		}
		cfg.targets = append(cfg.targets, rest[0])
		args = rest[1:]
	}
}
