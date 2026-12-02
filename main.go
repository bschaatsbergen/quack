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
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const usage = `usage: quack [flags] target...

Checks whether each target negotiates a post-quantum TLS key exchange.
A target is a URL, host, host:port, or IP (port defaults to 443).

flags:
  -k            skip certificate verification (needed for most bare IPs)
  -t duration   per-handshake timeout (default 5s)
  -json         print results as JSON lines
  -version      print the version and exit
  -h, -help     show this help

Flags may appear before or after targets; -- ends flag parsing.

exit status: 0 all PQC, 1 some not PQC, 2 some failed
`

// pqGroups are the post-quantum key exchanges crypto/tls can offer, in
// preference order.
var pqGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
}

// classicalGroups are the classical ECDHE groups crypto/tls can offer.
var classicalGroups = []tls.CurveID{
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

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

type verdict string

const (
	verdictPQC    verdict = "pqc"
	verdictNotPQC verdict = "not-pqc"
	verdictError  verdict = "error"
)

type result struct {
	Target  string  `json:"target"`
	Addr    string  `json:"addr,omitempty"`
	Verdict verdict `json:"verdict"`
	Group   string  `json:"group,omitempty"`
	Version string  `json:"tls_version,omitempty"`
	Cipher  string  `json:"cipher,omitempty"`
	Err     string  `json:"error,omitempty"`
}

// options control a single check.
type options struct {
	timeout  time.Duration
	insecure bool
}

// config is the parsed command line.
type config struct {
	options
	json    bool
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
		fmt.Fprint(stdout, usage)
		return 0
	case cfg.version:
		fmt.Fprintln(stdout, "quack", buildVersion())
		return 0
	case len(cfg.targets) == 0:
		fmt.Fprint(stderr, usage)
		return 2
	}

	results := make([]result, len(cfg.targets))
	var wg sync.WaitGroup
	for i, target := range cfg.targets {
		wg.Go(func() { results[i] = check(ctx, target, cfg.options) })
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
		case verdictNotPQC:
			code = max(code, 1)
		case verdictError:
			code = 2
		}
	}
	return code
}

func newFlagSet(cfg *config) *flag.FlagSet {
	fs := flag.NewFlagSet("quack", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // run prints usage and errors itself
	fs.BoolVar(&cfg.insecure, "k", false, "")
	fs.DurationVar(&cfg.timeout, "t", 5*time.Second, "")
	fs.BoolVar(&cfg.json, "json", false, "")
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

// check offers only post-quantum groups first. If that handshake fails it
// retries with only classical groups, which tells "not PQC" apart from
// "unreachable".
func check(ctx context.Context, target string, opts options) result {
	r := result{Target: target}
	addr, sni, err := parseTarget(target)
	if err != nil {
		r.Verdict, r.Err = verdictError, err.Error()
		return r
	}
	r.Addr = addr

	if st, err := handshake(ctx, addr, sni, pqGroups, opts); err == nil {
		r.Verdict = verdictPQC
		r.setState(st)
		return r
	}
	st, err := handshake(ctx, addr, sni, classicalGroups, opts)
	if err != nil {
		r.Verdict, r.Err = verdictError, shortErr(err)
		return r
	}
	r.Verdict = verdictNotPQC
	r.setState(st)
	return r
}

func (r *result) setState(st tls.ConnectionState) {
	r.Group = "RSA key exchange"
	if st.CurveID != 0 {
		r.Group = st.CurveID.String()
	}
	r.Version = tls.VersionName(st.Version)
	r.Cipher = tls.CipherSuiteName(st.CipherSuite)
}

func handshake(ctx context.Context, addr, sni string, groups []tls.CurveID, opts options) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:       sni,
		CurvePreferences: groups,
		// Allow old versions so legacy servers report "not PQC" rather
		// than an error.
		MinVersion: tls.VersionTLS10,
		// Verified by default so an interceptor cannot fake the negotiated
		// group; -k opts out for IPs and self-signed hosts.
		InsecureSkipVerify: opts.insecure,
	}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState(), nil
}

// parseTarget turns a URL, host, host:port, or IP into a dial address and an
// SNI server name (empty for IP literals).
func parseTarget(target string) (addr, sni string, err error) {
	s := strings.TrimSpace(target)
	if s == "" {
		return "", "", errors.New("empty target")
	}
	var host, port string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid url: %w", err)
		}
		host, port = u.Hostname(), u.Port()
		if port == "" && u.Scheme != "https" {
			if p, err := net.LookupPort("tcp", u.Scheme); err == nil {
				port = strconv.Itoa(p)
			}
		}
	} else {
		// Drop any path pasted without a scheme.
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if h, p, err := net.SplitHostPort(s); err == nil {
			host, port = h, p
		} else {
			host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("no host in %q", target)
	}
	if port == "" {
		port = "443"
	}
	if net.ParseIP(host) == nil {
		sni = host
	}
	return net.JoinHostPort(host, port), sni, nil
}

// shortErr unwraps the dial wrapper Go adds and rewrites the common failures
// into something a person can act on.
func shortErr(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if cerr, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return cerr.Err.Error() + " (use -k to skip verification)"
	}
	if oerr, ok := errors.AsType[*net.OpError](err); ok && oerr.Err != nil {
		return oerr.Err.Error()
	}
	return err.Error()
}

const (
	bold   = "1"
	dim    = "2"
	red    = "1;31"
	green  = "1;32"
	yellow = "1;33"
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

func (p printer) print(r result) {
	label, color, detail := "ERROR", red, r.Err
	switch r.Verdict {
	case verdictPQC:
		label, color, detail = "PQC", green, "("+r.Group+", "+r.Version+")"
	case verdictNotPQC:
		label, color, detail = "NO PQC", yellow, "("+r.Group+", "+r.Version+")"
	}
	fmt.Fprintf(p.w, "%s %s %s\n",
		p.paint(color, fmt.Sprintf("%-6s", label)),
		p.paint(bold, r.Target),
		p.paint(dim, detail))
}
