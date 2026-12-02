package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/bschaatsbergen/quack/internal/tlstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testOpts = Options{Timeout: 5 * time.Second, Insecure: true, Log: slog.New(slog.DiscardHandler)}

// Check

func TestCheckDetectsEachPostQuantumGroup(t *testing.T) {
	for _, g := range pqGroups {
		t.Run(g.String(), func(t *testing.T) {
			r := Check(t.Context(), tlstest.Server(t, g), testOpts)
			assert.Equal(t, PQC, r.Verdict)
			assert.Equal(t, g.String(), r.Group)
		})
	}
}

func TestCheckDetectsEachClassicalGroup(t *testing.T) {
	for _, g := range classicalGroups {
		t.Run(g.String(), func(t *testing.T) {
			r := Check(t.Context(), tlstest.Server(t, g), testOpts)
			assert.Equal(t, NotPQC, r.Verdict)
			assert.Equal(t, g.String(), r.Group)
		})
	}
}

func TestCheckServerDefaultsArePostQuantum(t *testing.T) {
	r := Check(t.Context(), tlstest.Server(t), testOpts)
	assert.Equal(t, PQC, r.Verdict)
}

func TestCheckReportsVersionAndCipher(t *testing.T) {
	r := Check(t.Context(), tlstest.Server(t), testOpts)
	assert.Equal(t, "TLS 1.3", r.Version)
	assert.NotEmpty(t, r.Cipher)
}

func TestCheckReportsDialAddress(t *testing.T) {
	addr := tlstest.Server(t)
	r := Check(t.Context(), addr, testOpts)
	assert.Equal(t, addr, r.Addr)
}

func TestCheckLeavesErrorEmptyOnSuccess(t *testing.T) {
	r := Check(t.Context(), tlstest.Server(t), testOpts)
	assert.Empty(t, r.Err)
}

func TestCheckVerifiesCertificateByDefault(t *testing.T) {
	opts := testOpts
	opts.Insecure = false
	r := Check(t.Context(), tlstest.Server(t), opts)
	assert.Equal(t, Error, r.Verdict)
	assert.Contains(t, r.Err, "use -k")
}

func TestCheckRejectsInvalidTarget(t *testing.T) {
	r := Check(t.Context(), "https://", testOpts)
	assert.Equal(t, Error, r.Verdict)
	assert.Contains(t, r.Err, "no host")
}

func TestCheckReportsRefusedConnection(t *testing.T) {
	addr := tlstest.Closed(t)
	_, dialErr := net.Dial("tcp", addr) // the wording differs per OS
	require.Error(t, dialErr)
	r := Check(t.Context(), addr, testOpts)
	assert.Equal(t, Error, r.Verdict)
	assert.Equal(t, shortErr(dialErr), r.Err)
}

func TestCheckTimesOut(t *testing.T) {
	opts := testOpts
	opts.Timeout = 50 * time.Millisecond
	r := Check(t.Context(), tlstest.Silent(t), opts)
	assert.Equal(t, Error, r.Verdict)
	assert.Equal(t, "timed out", r.Err)
}

func TestCheckHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := Check(ctx, tlstest.Silent(t), testOpts)
	assert.Equal(t, Error, r.Verdict)
	assert.Equal(t, "canceled", r.Err)
}

// setState

func TestSetStateNamesRSAKeyExchange(t *testing.T) {
	var r Result
	r.setState(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_GCM_SHA256})
	assert.Equal(t, "RSA key exchange", r.Group)
}

func TestSetStateNamesVersionAndCipher(t *testing.T) {
	var r Result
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
