package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testOpts = options{timeout: 5 * time.Second, insecure: true, log: slog.New(slog.DiscardHandler)}

// newServer starts a TLS server on loopback that accepts only the given key
// exchange groups (none means crypto/tls defaults) and returns its address.
func newServer(t *testing.T, groups ...tls.CurveID) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{selfSigned(t)},
		CurvePreferences: groups,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// newSilentServer accepts TCP connections and never answers.
func newSilentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	return ln.Addr().String()
}

// closedAddr returns a loopback address with nothing listening on it.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "quack test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func runQuack(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(t.Context(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// check

func TestCheckDetectsEachPostQuantumGroup(t *testing.T) {
	for _, g := range pqGroups {
		t.Run(g.String(), func(t *testing.T) {
			r := check(t.Context(), newServer(t, g), testOpts)
			assert.Equal(t, verdictPQC, r.Verdict)
			assert.Equal(t, g.String(), r.Group)
		})
	}
}

func TestCheckDetectsEachClassicalGroup(t *testing.T) {
	for _, g := range classicalGroups {
		t.Run(g.String(), func(t *testing.T) {
			r := check(t.Context(), newServer(t, g), testOpts)
			assert.Equal(t, verdictNotPQC, r.Verdict)
			assert.Equal(t, g.String(), r.Group)
		})
	}
}

func TestCheckServerDefaultsArePostQuantum(t *testing.T) {
	r := check(t.Context(), newServer(t), testOpts)
	assert.Equal(t, verdictPQC, r.Verdict)
}

func TestCheckReportsVersionAndCipher(t *testing.T) {
	r := check(t.Context(), newServer(t), testOpts)
	assert.Equal(t, "TLS 1.3", r.Version)
	assert.NotEmpty(t, r.Cipher)
}

func TestCheckReportsDialAddress(t *testing.T) {
	addr := newServer(t)
	r := check(t.Context(), addr, testOpts)
	assert.Equal(t, addr, r.Addr)
}

func TestCheckLeavesErrorEmptyOnSuccess(t *testing.T) {
	r := check(t.Context(), newServer(t), testOpts)
	assert.Empty(t, r.Err)
}

func TestCheckVerifiesCertificateByDefault(t *testing.T) {
	r := check(t.Context(), newServer(t), options{timeout: 5 * time.Second, log: testOpts.log})
	assert.Equal(t, verdictError, r.Verdict)
	assert.Contains(t, r.Err, "use -k")
}

func TestCheckRejectsInvalidTarget(t *testing.T) {
	r := check(t.Context(), "https://", testOpts)
	assert.Equal(t, verdictError, r.Verdict)
	assert.Contains(t, r.Err, "no host")
}

func TestCheckReportsRefusedConnection(t *testing.T) {
	addr := closedAddr(t)
	_, dialErr := net.Dial("tcp", addr) // the wording differs per OS
	require.Error(t, dialErr)
	r := check(t.Context(), addr, testOpts)
	assert.Equal(t, verdictError, r.Verdict)
	assert.Equal(t, shortErr(dialErr), r.Err)
}

func TestCheckTimesOut(t *testing.T) {
	r := check(t.Context(), newSilentServer(t), options{timeout: 50 * time.Millisecond, insecure: true, log: testOpts.log})
	assert.Equal(t, verdictError, r.Verdict)
	assert.Equal(t, "timed out", r.Err)
}

func TestCheckHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := check(ctx, newSilentServer(t), testOpts)
	assert.Equal(t, verdictError, r.Verdict)
	assert.Equal(t, "canceled", r.Err)
}

// setState

func TestSetStateNamesRSAKeyExchange(t *testing.T) {
	var r result
	r.setState(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_GCM_SHA256})
	assert.Equal(t, "RSA key exchange", r.Group)
}

func TestSetStateNamesVersionAndCipher(t *testing.T) {
	var r result
	r.setState(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_GCM_SHA256})
	assert.Equal(t, "TLS 1.2", r.Version)
	assert.Equal(t, "TLS_RSA_WITH_AES_128_GCM_SHA256", r.Cipher)
}

// parseTarget

func TestParseTarget(t *testing.T) {
	tests := map[string]struct{ addr, host string }{
		"https://bschaatsbergen.com":        {"bschaatsbergen.com:443", "bschaatsbergen.com"},
		"https://example.com:8443/path?q=1": {"example.com:8443", "example.com"},
		"  example.com  ":                   {"example.com:443", "example.com"},
		"example.com":                       {"example.com:443", "example.com"},
		"example.com/some/path":             {"example.com:443", "example.com"},
		"example.com?q=1":                   {"example.com:443", "example.com"},
		"example.com:8443":                  {"example.com:8443", "example.com"},
		"1.1.1.1":                           {"1.1.1.1:443", "1.1.1.1"},
		"https://1.1.1.1/":                  {"1.1.1.1:443", "1.1.1.1"},
		"[2606:4700::1111]:853":             {"[2606:4700::1111]:853", "2606:4700::1111"},
		"[2606:4700::1111]":                 {"[2606:4700::1111]:443", "2606:4700::1111"},
		"2606:4700::1111":                   {"[2606:4700::1111]:443", "2606:4700::1111"},
		"https://[2606:4700::1111]/":        {"[2606:4700::1111]:443", "2606:4700::1111"},
		"unknownscheme://example.com":       {"example.com:443", "example.com"},
	}
	for in, want := range tests {
		t.Run(in, func(t *testing.T) {
			addr, host, err := parseTarget(in)
			require.NoError(t, err)
			assert.Equal(t, want.addr, addr)
			assert.Equal(t, want.host, host)
		})
	}
}

func TestParseTargetUsesSchemePort(t *testing.T) {
	p, err := net.LookupPort("tcp", "ldaps")
	if err != nil {
		t.Skip("no ldaps entry in the services database")
	}
	addr, _, err := parseTarget("ldaps://ldap.example.com")
	require.NoError(t, err)
	assert.Equal(t, "ldap.example.com:"+strconv.Itoa(p), addr)
}

func TestParseTargetRejects(t *testing.T) {
	for _, in := range []string{"", "   ", "https://", "https://:443", ":443", "/path", "http://%zz"} {
		t.Run(in, func(t *testing.T) {
			_, _, err := parseTarget(in)
			assert.Error(t, err)
		})
	}
}

// shortErr

func TestShortErrTimeout(t *testing.T) {
	assert.Equal(t, "timed out", shortErr(fmt.Errorf("dial: %w", context.DeadlineExceeded)))
}

func TestShortErrCanceled(t *testing.T) {
	assert.Equal(t, "canceled", shortErr(context.Canceled))
}

func TestShortErrCertificateSuggestsInsecure(t *testing.T) {
	err := &tls.CertificateVerificationError{Err: errors.New("bad cert")}
	assert.Equal(t, "bad cert (use -k to skip verification)", shortErr(err))
}

func TestShortErrUnwrapsDialError(t *testing.T) {
	err := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	assert.Equal(t, "connection refused", shortErr(err))
}

func TestShortErrPassesThroughOthers(t *testing.T) {
	assert.Equal(t, "boom", shortErr(errors.New("boom")))
}

// run

func TestRunExitsZeroWhenAllPQC(t *testing.T) {
	code, _, _ := runQuack(t, "-k", newServer(t, tls.X25519MLKEM768))
	assert.Equal(t, 0, code)
}

func TestRunExitsOneWhenSomeNotPQC(t *testing.T) {
	code, _, _ := runQuack(t, "-k", newServer(t, tls.X25519MLKEM768), newServer(t, tls.X25519))
	assert.Equal(t, 1, code)
}

func TestRunExitsTwoWhenAnyFails(t *testing.T) {
	code, _, _ := runQuack(t, "-k", newServer(t, tls.X25519), "https://")
	assert.Equal(t, 2, code)
}

func TestRunPrintsPQCLine(t *testing.T) {
	addr := newServer(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", addr)
	assert.Equal(t, "PQC    "+addr+" (X25519MLKEM768, TLS 1.3)\n", stdout)
}

func TestRunPrintsNotPQCLine(t *testing.T) {
	addr := newServer(t, tls.X25519)
	_, stdout, _ := runQuack(t, "-k", addr)
	assert.Equal(t, "NO PQC "+addr+" (X25519, TLS 1.3)\n", stdout)
}

func TestRunPrintsErrorLine(t *testing.T) {
	_, stdout, _ := runQuack(t, "https://")
	assert.Equal(t, "ERROR  https:// no host in \"https://\"\n", stdout)
}

func TestRunKeepsArgumentOrder(t *testing.T) {
	pq, classical := newServer(t, tls.X25519MLKEM768), newServer(t, tls.X25519)
	_, stdout, _ := runQuack(t, "-k", classical, pq)
	assert.Regexp(t, `^NO PQC .*\nPQC `, stdout)
}

func TestRunPrintsJSONLines(t *testing.T) {
	addr := newServer(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-json", addr)
	var r result
	require.NoError(t, json.Unmarshal([]byte(stdout), &r))
	assert.Equal(t, result{Target: addr, Addr: addr, Verdict: verdictPQC, Group: "X25519MLKEM768", Version: "TLS 1.3", Cipher: r.Cipher}, r)
}

func TestRunWithoutTargetsPrintsHelp(t *testing.T) {
	_, stdout, stderr := runQuack(t)
	assert.Equal(t, duck+"\n"+usage, stdout)
	assert.Empty(t, stderr)
}

func TestRunWithoutTargetsExitsTwo(t *testing.T) {
	code, _, _ := runQuack(t)
	assert.Equal(t, 2, code)
}

func TestRunShortHelpPrintsUsageToStdout(t *testing.T) {
	code, stdout, stderr := runQuack(t, "-h")
	assert.Equal(t, 0, code)
	assert.Equal(t, duck+"\n"+usage, stdout)
	assert.Empty(t, stderr)
}

func TestRunLongHelpPrintsUsageToStdout(t *testing.T) {
	code, stdout, _ := runQuack(t, "--help")
	assert.Equal(t, 0, code)
	assert.Equal(t, duck+"\n"+usage, stdout)
}

func TestRunHelpAfterTargetPrintsUsage(t *testing.T) {
	code, stdout, _ := runQuack(t, "example.com", "-h")
	assert.Equal(t, 0, code)
	assert.Equal(t, duck+"\n"+usage, stdout)
}

func TestRunFlagAfterTarget(t *testing.T) {
	code, _, _ := runQuack(t, newServer(t, tls.X25519MLKEM768), "-k")
	assert.Equal(t, 0, code)
}

func TestRunUnknownFlagNamesIt(t *testing.T) {
	_, _, stderr := runQuack(t, "-nope")
	assert.Contains(t, stderr, "quack: flag provided but not defined: -nope")
}

func TestRunUnknownFlagPrintsUsage(t *testing.T) {
	_, _, stderr := runQuack(t, "-nope")
	assert.Contains(t, stderr, usage)
}

func TestRunDebugLogsHandshake(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", newServer(t, tls.X25519MLKEM768))
	assert.Contains(t, stderr, `msg="tls handshake complete"`)
	assert.Contains(t, stderr, "group=X25519MLKEM768")
}

func TestRunDebugLogsPeerCertificate(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", newServer(t))
	assert.Contains(t, stderr, `msg="peer certificate"`)
	assert.Contains(t, stderr, `subject="CN=quack test"`)
}

func TestRunDebugLogsFailedProbe(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", newServer(t, tls.X25519))
	assert.Contains(t, stderr, `msg="tls handshake failed" target=`)
	assert.Contains(t, stderr, "probe=post-quantum")
}

func TestRunDebugLogsVerdict(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", newServer(t, tls.X25519))
	assert.Contains(t, stderr, "verdict=not-pqc")
}

func TestRunDebugKeepsStdoutClean(t *testing.T) {
	addr := newServer(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-debug", addr)
	assert.Equal(t, "PQC    "+addr+" (X25519MLKEM768, TLS 1.3)\n", stdout)
}

func TestRunWithoutDebugLogsNothing(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", newServer(t))
	assert.Empty(t, stderr)
}

// parseArgs

func TestParseArgsFlagsBeforeTargets(t *testing.T) {
	cfg, err := parseArgs([]string{"-k", "a", "b"})
	require.NoError(t, err)
	assert.True(t, cfg.insecure)
	assert.Equal(t, []string{"a", "b"}, cfg.targets)
}

func TestParseArgsFlagsBetweenAndAfterTargets(t *testing.T) {
	cfg, err := parseArgs([]string{"a", "-t", "2s", "b", "-json"})
	require.NoError(t, err)
	assert.Equal(t, 2*time.Second, cfg.timeout)
	assert.True(t, cfg.json)
	assert.Equal(t, []string{"a", "b"}, cfg.targets)
}

func TestParseArgsDoubleDashEndsFlags(t *testing.T) {
	cfg, err := parseArgs([]string{"a", "--", "-k", "b"})
	require.NoError(t, err)
	assert.False(t, cfg.insecure)
	assert.Equal(t, []string{"a", "-k", "b"}, cfg.targets)
}

func TestParseArgsDefaults(t *testing.T) {
	cfg, err := parseArgs(nil)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, cfg.timeout)
	assert.False(t, cfg.insecure)
	assert.Empty(t, cfg.targets)
}

func TestParseArgsRejectsBadDuration(t *testing.T) {
	_, err := parseArgs([]string{"-t", "soon"})
	assert.Error(t, err)
}

func TestUsageListsEveryFlag(t *testing.T) {
	newFlagSet(&config{}).VisitAll(func(f *flag.Flag) {
		assert.Contains(t, usage, "-"+f.Name)
	})
}

func TestRunUnknownFlagExitsTwo(t *testing.T) {
	code, _, _ := runQuack(t, "-nope")
	assert.Equal(t, 2, code)
}

func TestRunQuackQuackAnswers(t *testing.T) {
	code, stdout, _ := runQuack(t, "quack")
	assert.Equal(t, 0, code)
	assert.Equal(t, duck+"\nquack! 100% post-quantum duck.\n", stdout)
}

func TestRunQuackWithPortIsATarget(t *testing.T) {
	_, stdout, _ := runQuack(t, "-t", "50ms", "quack:1")
	assert.True(t, strings.HasPrefix(stdout, "ERROR  quack:1 "))
}

func TestRunQuackAmongTargetsIsATarget(t *testing.T) {
	_, stdout, _ := runQuack(t, "-t", "50ms", "quack", "https://")
	assert.True(t, strings.HasPrefix(stdout, "ERROR  quack "))
}

func TestRunPrintsVersion(t *testing.T) {
	code, stdout, _ := runQuack(t, "-version")
	assert.Equal(t, 0, code)
	assert.Equal(t, "quack dev\n", stdout)
}

// printer

func TestPrinterPlain(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf}.print(result{Target: "example.com", Verdict: verdictPQC, Group: "X25519MLKEM768", Version: "TLS 1.3"})
	assert.Equal(t, "PQC    example.com (X25519MLKEM768, TLS 1.3)\n", buf.String())
}

func TestPrinterColor(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(result{Target: "example.com", Verdict: verdictPQC, Group: "X25519MLKEM768", Version: "TLS 1.3"})
	assert.Equal(t, "\x1b[1;33mPQC   \x1b[0m \x1b[1mexample.com\x1b[0m \x1b[2m(X25519MLKEM768, TLS 1.3)\x1b[0m\n", buf.String())
}

func TestPrinterNotPQCIsPlainYellow(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(result{Target: "example.com", Verdict: verdictNotPQC, Group: "X25519", Version: "TLS 1.3"})
	assert.True(t, strings.HasPrefix(buf.String(), "\x1b[33mNO PQC\x1b[0m"))
}

func TestPrinterErrorIsDimYellow(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(result{Target: "example.com", Verdict: verdictError, Err: "boom"})
	assert.True(t, strings.HasPrefix(buf.String(), "\x1b[2;33mERROR \x1b[0m"))
}

func TestPrinterHelpPlain(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf}.help()
	assert.Equal(t, duck+"\n"+usage, buf.String())
}

func TestPrinterHelpColorsDuck(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.help()
	assert.True(t, strings.HasPrefix(buf.String(), "\x1b[33m"+duck+"\x1b[0m"))
}

func TestPrinterHelpColorsHeadings(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.help()
	for _, h := range []string{"usage:", "flags:", "exit status:"} {
		assert.Contains(t, buf.String(), "\x1b[1;33m"+h+"\x1b[0m")
	}
}

func TestNewPrinterNoColorForNonTerminal(t *testing.T) {
	assert.False(t, newPrinter(&bytes.Buffer{}).color)
}

// buildVersion

func TestBuildVersionPrefersLinkerValue(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"
	assert.Equal(t, "v1.2.3", buildVersion())
}
