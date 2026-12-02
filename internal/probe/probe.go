// Package probe checks whether a TLS endpoint negotiates a post-quantum key
// exchange.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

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

// Verdict is the outcome of a check.
type Verdict string

// Verdicts a check can reach.
const (
	PQC    Verdict = "pqc"     // a post-quantum key exchange was negotiated
	NotPQC Verdict = "not-pqc" // reachable, but only classically
	Error  Verdict = "error"   // could not be checked
)

// Result describes one checked target.
type Result struct {
	Target  string  `json:"target"`
	Addr    string  `json:"addr,omitempty"`
	Verdict Verdict `json:"verdict"`
	Group   string  `json:"group,omitempty"` // negotiated key exchange
	Version string  `json:"tls_version,omitempty"`
	Cipher  string  `json:"cipher,omitempty"`
	Err     string  `json:"error,omitempty"`
}

// Options control a check.
type Options struct {
	Timeout  time.Duration
	Insecure bool // skip certificate verification
	Log      *slog.Logger
}

// Check offers only post-quantum groups first. If that handshake fails it
// retries with only classical groups, which tells "not PQC" apart from
// "unreachable".
func Check(ctx context.Context, target string, opts Options) Result {
	log := opts.Log
	r := Result{Target: target}
	addr, host, err := parseTarget(target)
	if err != nil {
		log.Debug("invalid target", "err", err)
		r.Verdict, r.Err = Error, err.Error()
		return r
	}
	r.Addr = addr
	log.Debug("parsed target", "addr", addr, "server_name", host)

	opts.Log = log.With("probe", "post-quantum")
	if st, err := handshake(ctx, addr, host, pqGroups, opts); err == nil {
		r.Verdict = PQC
		r.setState(st)
		log.Debug("verdict", "verdict", r.Verdict, "group", r.Group)
		return r
	}
	opts.Log = log.With("probe", "classical")
	st, err := handshake(ctx, addr, host, classicalGroups, opts)
	if err != nil {
		r.Verdict, r.Err = Error, shortErr(err)
		log.Debug("verdict", "verdict", r.Verdict, "err", r.Err)
		return r
	}
	r.Verdict = NotPQC
	r.setState(st)
	log.Debug("verdict", "verdict", r.Verdict, "group", r.Group)
	return r
}

func (r *Result) setState(st tls.ConnectionState) {
	r.Group = "RSA key exchange"
	if st.CurveID != 0 {
		r.Group = st.CurveID.String()
	}
	r.Version = tls.VersionName(st.Version)
	r.Cipher = tls.CipherSuiteName(st.CipherSuite)
}

func handshake(ctx context.Context, addr, serverName string, groups []tls.CurveID, opts Options) (tls.ConnectionState, error) {
	log := opts.Log
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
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
		// crypto/tls leaves IP literals out of SNI on its own.
		ServerName:       serverName,
		CurvePreferences: groups,
		// Allow old versions so legacy servers report "not PQC" rather
		// than an error.
		MinVersion: tls.VersionTLS10,
		// Verified by default so an interceptor cannot fake the negotiated
		// group; -k opts out for IPs and self-signed hosts.
		InsecureSkipVerify: opts.Insecure,
	})
	log.Debug("sending client hello", "server_name", serverName, "groups", groupNames(groups),
		"min_version", "TLS 1.0", "verify_certificate", !opts.Insecure)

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
// host to verify the certificate against.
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
