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
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"runtime"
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
  -debug        log every step of each check to stderr
  -version      print the version and exit
  -h, -help     show this help

Flags may appear before or after targets; -- ends flag parsing.

exit status: 0 all PQC, 1 some not PQC, 2 some failed
`

// duck heads the help text.
const duck = "    __\n___( o)>\n\\ <_. )\n `---'\n"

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
	log      *slog.Logger
}

// config is the parsed command line.
type config struct {
	options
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

	cfg.log = slog.New(slog.DiscardHandler)
	if cfg.debug {
		cfg.log = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	cfg.log.Debug("starting", "version", buildVersion(), "go", runtime.Version(),
		"targets", cfg.targets, "timeout", cfg.timeout, "insecure", cfg.insecure, "json", cfg.json)

	results := make([]result, len(cfg.targets))
	var wg sync.WaitGroup
	for i, target := range cfg.targets {
		opts := cfg.options
		opts.log = cfg.log.With("target", target)
		wg.Go(func() { results[i] = check(ctx, target, opts) })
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

// check offers only post-quantum groups first. If that handshake fails it
// retries with only classical groups, which tells "not PQC" apart from
// "unreachable".
func check(ctx context.Context, target string, opts options) result {
	log := opts.log
	r := result{Target: target}
	addr, host, err := parseTarget(target)
	if err != nil {
		log.Debug("invalid target", "err", err)
		r.Verdict, r.Err = verdictError, err.Error()
		return r
	}
	r.Addr = addr
	log.Debug("parsed target", "addr", addr, "server_name", host)

	opts.log = log.With("probe", "post-quantum")
	if st, err := handshake(ctx, addr, host, pqGroups, opts); err == nil {
		r.Verdict = verdictPQC
		r.setState(st)
		log.Debug("verdict", "verdict", r.Verdict, "group", r.Group)
		return r
	}
	opts.log = log.With("probe", "classical")
	st, err := handshake(ctx, addr, host, classicalGroups, opts)
	if err != nil {
		r.Verdict, r.Err = verdictError, shortErr(err)
		log.Debug("verdict", "verdict", r.Verdict, "err", r.Err)
		return r
	}
	r.Verdict = verdictNotPQC
	r.setState(st)
	log.Debug("verdict", "verdict", r.Verdict, "group", r.Group)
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

func handshake(ctx context.Context, addr, serverName string, groups []tls.CurveID, opts options) (tls.ConnectionState, error) {
	log := opts.log
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()

	if log.Enabled(ctx, slog.LevelDebug) && net.ParseIP(serverName) == nil {
		ips, err := net.DefaultResolver.LookupHost(ctx, serverName)
		log.Debug("resolved", "host", serverName, "ips", ips, "err", err)
	}

	start := time.Now()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		log.Debug("tcp connect failed", "addr", addr, "elapsed", time.Since(start), "err", err)
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	log.Debug("tcp connected", "local", raw.LocalAddr(), "remote", raw.RemoteAddr(), "elapsed", time.Since(start))

	conn := tls.Client(raw, &tls.Config{
		ServerName:       serverName,
		CurvePreferences: groups,
		// Allow old versions so legacy servers report "not PQC" rather
		// than an error.
		MinVersion: tls.VersionTLS10,
		// Verified by default so an interceptor cannot fake the negotiated
		// group; -k opts out for IPs and self-signed hosts.
		InsecureSkipVerify: opts.insecure,
	})
	log.Debug("sending client hello", "server_name", serverName, "groups", groupNames(groups),
		"min_version", "TLS 1.0", "verify_certificate", !opts.insecure)

	start = time.Now()
	if err := conn.HandshakeContext(ctx); err != nil {
		log.Debug("tls handshake failed", "elapsed", time.Since(start), "err", err)
		return tls.ConnectionState{}, err
	}
	st := conn.ConnectionState()
	log.Debug("tls handshake complete",
		"elapsed", time.Since(start),
		"version", tls.VersionName(st.Version),
		"cipher", tls.CipherSuiteName(st.CipherSuite),
		"group", st.CurveID.String(),
		"hello_retry_request", st.HelloRetryRequest,
		"alpn", st.NegotiatedProtocol,
		"resumed", st.DidResume,
		"ech_accepted", st.ECHAccepted,
		"ocsp_stapled", len(st.OCSPResponse) > 0,
		"scts", len(st.SignedCertificateTimestamps),
		"verified_chains", len(st.VerifiedChains))
	for i, c := range st.PeerCertificates {
		log.Debug("peer certificate",
			"index", i,
			"subject", c.Subject.String(),
			"issuer", c.Issuer.String(),
			"dns_names", c.DNSNames,
			"ip_addresses", c.IPAddresses,
			"serial", c.SerialNumber.String(),
			"not_before", c.NotBefore,
			"not_after", c.NotAfter,
			"signature_algorithm", c.SignatureAlgorithm.String(),
			"public_key_algorithm", c.PublicKeyAlgorithm.String())
	}
	return st, nil
}

func groupNames(groups []tls.CurveID) []string {
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.String()
	}
	return names
}

// parseTarget turns a URL, host, host:port, or IP into a dial address and the
// host to verify the certificate against. crypto/tls leaves IP literals out
// of SNI on its own.
func parseTarget(target string) (addr, host string, err error) {
	s := strings.TrimSpace(target)
	if s == "" {
		return "", "", errors.New("empty target")
	}
	var port string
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
	return net.JoinHostPort(host, port), host, nil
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

func (p printer) print(r result) {
	label, color, detail := "ERROR", dimYellow, r.Err
	switch r.Verdict {
	case verdictPQC:
		label, color, detail = "PQC", boldYellow, "("+r.Group+", "+r.Version+")"
	case verdictNotPQC:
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
