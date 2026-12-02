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
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
	"github.com/bschaatsbergen/quack/internal/view"
)

const usage = `usage: quack [flags] target...

Checks whether each target negotiates a post-quantum TLS key exchange.
A target is a URL, host, host:port, or IP (port defaults to 443).
A target of - reads more targets from stdin, one per line; blank lines and
lines starting with # are skipped.

flags:
  -k            skip certificate verification (needed for most bare IPs)
  -t duration   per-handshake timeout (default 5s)
  -c n          check at most n targets at once (default 16)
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
	limit   int // concurrent checks
	json    bool
	debug   bool
	help    bool
	version bool
	targets []string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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

	if slices.Contains(cfg.targets, "-") {
		if cfg.targets, err = expandStdin(cfg.targets, stdin); err != nil {
			v.Error(err)
			return 2
		}
	}

	log := v.Logger(cfg.debug)
	log.Debug("starting", "version", buildVersion(), "go", runtime.Version(),
		"targets", cfg.targets, "timeout", cfg.Timeout, "insecure", cfg.Insecure,
		"limit", cfg.limit, "json", cfg.json)

	results := checkAll(ctx, cfg.targets, cfg.limit, func(target string) probe.Result {
		opts := cfg.Options
		opts.Log = log.With("target", target)
		return probe.Check(ctx, target, opts)
	})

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

// checkAll runs check on every target with at most limit checks in flight,
// and returns the results in target order
func checkAll(ctx context.Context, targets []string, limit int, check func(target string) probe.Result) []probe.Result {
	results := make([]probe.Result, len(targets))
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				// check sees the canceled context and returns at once
			}
			results[i] = check(target)
		})
	}
	wg.Wait()
	return results
}

// expandStdin replaces each "-" in targets with the targets read from stdin
func expandStdin(targets []string, stdin io.Reader) ([]string, error) {
	var read []string
	sc := bufio.NewScanner(stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		read = append(read, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading stdin: %w", err)
	}
	if len(read) == 0 {
		return nil, errors.New("no targets on stdin")
	}
	var out []string
	for _, t := range targets {
		if t == "-" {
			out = append(out, read...)
			read = nil // stdin is consumed once
			continue
		}
		out = append(out, t)
	}
	return out, nil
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
	fs.IntVar(&cfg.limit, "c", 16, "")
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
			return cfg, cfg.validate()
		}
		if len(rest) == 0 {
			return cfg, cfg.validate()
		}
		cfg.targets = append(cfg.targets, rest[0])
		args = rest[1:]
	}
}

func (cfg config) validate() error {
	if cfg.limit < 1 {
		return fmt.Errorf("-c must be at least 1, got %d", cfg.limit)
	}
	return nil
}
