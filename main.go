// Command quack reports whether a TLS endpoint negotiates a post-quantum key
// exchange (ML-KEM, alone or in a hybrid with a classical group).
//
// Usage:
//
//	quack [flags] target...
//
// A target may be a URL, a host, a host:port, or an IP address. The port
// defaults to 443. Run quack -h for the flags.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
)

const usage = `usage: quack [flags] target...

Checks whether each target negotiates a post-quantum TLS key exchange.
A target is a URL, host, host:port, or IP (port defaults to 443).

flags:
  -k            skip certificate verification (needed for most bare IPs)
  -t duration   per-handshake timeout (default 5s)
  -json         print results as JSON lines
  -debug        log every step of each check to stderr
  -version      print the version and exit
  -h, -help     show this help

Flags may appear before or after targets; -- ends flag parsing.

exit status: 0 all PQC, 1 some not PQC, 2 some failed
`

// duck heads the help text.
const duck = "    __\n___( o)>\n\\ <_. )\n `---'\n"

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

// buildVersion reports the release version, or the module version when
// installed with go install.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// config is the parsed command line.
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
	switch {
	case err != nil:
		fmt.Fprintf(stderr, "quack: %v\n\n%s", err, usage)
		return 2
	case cfg.help:
		newPrinter(stdout).help()
		return 0
	case cfg.version:
		fmt.Fprintln(stdout, "quack", buildVersion())
		return 0
	case len(cfg.targets) == 0:
		// Same help as -h, but a non-zero exit so an empty target list in a
		// script is not mistaken for "all PQC".
		newPrinter(stdout).help()
		return 2
	case len(cfg.targets) == 1 && cfg.targets[0] == "quack":
		newPrinter(stdout).quack()
		return 0
	}

	cfg.Log = slog.New(slog.DiscardHandler)
	if cfg.debug {
		cfg.Log = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	cfg.Log.Debug("starting", "version", buildVersion(), "go", runtime.Version(),
		"targets", cfg.targets, "timeout", cfg.Timeout, "insecure", cfg.Insecure, "json", cfg.json)

	results := make([]probe.Result, len(cfg.targets))
	var wg sync.WaitGroup
	for i, target := range cfg.targets {
		opts := cfg.Options
		opts.Log = cfg.Log.With("target", target)
		wg.Go(func() { results[i] = probe.Check(ctx, target, opts) })
	}
	wg.Wait()

	enc := json.NewEncoder(stdout)
	p := newPrinter(stdout)
	code := 0
	for _, r := range results {
		if cfg.json {
			if err := enc.Encode(r); err != nil {
				fmt.Fprintln(stderr, "quack:", err)
				return 2
			}
		} else {
			p.print(r)
		}
		switch r.Verdict {
		case probe.NotPQC:
			code = max(code, 1)
		case probe.Error:
			code = 2
		}
	}
	return code
}

func newFlagSet(cfg *config) *flag.FlagSet {
	fs := flag.NewFlagSet("quack", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // run prints usage and errors itself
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
// first target, so "quack example.com -k" works. A "--" ends flag parsing.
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

const (
	bold       = "1"
	dim        = "2"
	yellow     = "33"
	boldYellow = "1;33"
	dimYellow  = "2;33"
)

type printer struct {
	w     io.Writer
	color bool
}

// newPrinter enables color only on a terminal, honoring NO_COLOR and
// TERM=dumb.
func newPrinter(w io.Writer) printer {
	color := os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	f, ok := w.(*os.File)
	if !ok {
		color = false
	} else if fi, err := f.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		color = false
	}
	return printer{w: w, color: color}
}

func (p printer) paint(code, s string) string {
	if !p.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p printer) print(r probe.Result) {
	label, color, detail := "ERROR", dimYellow, r.Err
	switch r.Verdict {
	case probe.PQC:
		label, color, detail = "PQC", boldYellow, "("+r.Group+", "+r.Version+")"
	case probe.NotPQC:
		label, color, detail = "NO PQC", yellow, "("+r.Group+", "+r.Version+")"
	}
	fmt.Fprintf(p.w, "%s %s %s\n",
		p.paint(color, fmt.Sprintf("%-6s", label)),
		p.paint(bold, r.Target),
		p.paint(dim, detail))
}

// help prints the duck and the usage text, with section headings in yellow.
func (p printer) help() {
	headings := strings.NewReplacer(
		"usage:", p.paint(boldYellow, "usage:"),
		"flags:", p.paint(boldYellow, "flags:"),
		"exit status:", p.paint(boldYellow, "exit status:"))
	fmt.Fprint(p.w, p.paint(yellow, duck), "\n", headings.Replace(usage))
}

// quack answers "quack quack". A host literally named quack can still be
// checked as quack:443.
func (p printer) quack() {
	fmt.Fprint(p.w, p.paint(yellow, duck), "\n",
		p.paint(boldYellow, "quack!"), " 100% post-quantum duck.\n")
}
