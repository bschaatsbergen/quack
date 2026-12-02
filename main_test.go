package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
	"github.com/bschaatsbergen/quack/internal/tlstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runQuack(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(t.Context(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// run

func TestRunExitsZeroWhenAllPQC(t *testing.T) {
	code, _, _ := runQuack(t, "-k", tlstest.Server(t, tls.X25519MLKEM768))
	assert.Equal(t, 0, code)
}

func TestRunExitsOneWhenSomeNotPQC(t *testing.T) {
	code, _, _ := runQuack(t, "-k", tlstest.Server(t, tls.X25519MLKEM768), tlstest.Server(t, tls.X25519))
	assert.Equal(t, 1, code)
}

func TestRunExitsTwoWhenAnyFails(t *testing.T) {
	code, _, _ := runQuack(t, "-k", tlstest.Server(t, tls.X25519), "https://")
	assert.Equal(t, 2, code)
}

func TestRunPrintsPQCLine(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", addr)
	assert.Equal(t, "PQC    "+addr+" (X25519MLKEM768, TLS 1.3)\n", stdout)
}

func TestRunPrintsNotPQCLine(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519)
	_, stdout, _ := runQuack(t, "-k", addr)
	assert.Equal(t, "NO PQC "+addr+" (X25519, TLS 1.3)\n", stdout)
}

func TestRunPrintsErrorLine(t *testing.T) {
	_, stdout, _ := runQuack(t, "https://")
	assert.Equal(t, "ERROR  https:// no host in \"https://\"\n", stdout)
}

func TestRunKeepsArgumentOrder(t *testing.T) {
	pq, classical := tlstest.Server(t, tls.X25519MLKEM768), tlstest.Server(t, tls.X25519)
	_, stdout, _ := runQuack(t, "-k", classical, pq)
	assert.Regexp(t, `^NO PQC .*\nPQC `, stdout)
}

func TestRunPrintsJSONLines(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-json", addr)
	var r probe.Result
	require.NoError(t, json.Unmarshal([]byte(stdout), &r))
	assert.Equal(t, probe.Result{Target: addr, Addr: addr, Verdict: probe.PQC, Group: "X25519MLKEM768", Version: "TLS 1.3", Cipher: r.Cipher}, r)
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
	code, _, _ := runQuack(t, tlstest.Server(t, tls.X25519MLKEM768), "-k")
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
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519MLKEM768))
	assert.Contains(t, stderr, `msg="tls handshake complete"`)
	assert.Contains(t, stderr, "group=X25519MLKEM768")
}

func TestRunDebugLogsPeerCertificate(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t))
	assert.Contains(t, stderr, `msg="peer certificate"`)
	assert.Contains(t, stderr, `subject="CN=`+tlstest.CommonName+`"`)
}

func TestRunDebugLogsFailedProbe(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519))
	assert.Contains(t, stderr, `msg="tls handshake failed" target=`)
	assert.Contains(t, stderr, "probe=post-quantum")
}

func TestRunDebugLogsVerdict(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519))
	assert.Contains(t, stderr, "verdict=not-pqc")
}

func TestRunDebugKeepsStdoutClean(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-debug", addr)
	assert.Equal(t, "PQC    "+addr+" (X25519MLKEM768, TLS 1.3)\n", stdout)
}

func TestRunWithoutDebugLogsNothing(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", tlstest.Server(t))
	assert.Empty(t, stderr)
}

// parseArgs

func TestParseArgsFlagsBeforeTargets(t *testing.T) {
	cfg, err := parseArgs([]string{"-k", "a", "b"})
	require.NoError(t, err)
	assert.True(t, cfg.Insecure)
	assert.Equal(t, []string{"a", "b"}, cfg.targets)
}

func TestParseArgsFlagsBetweenAndAfterTargets(t *testing.T) {
	cfg, err := parseArgs([]string{"a", "-t", "2s", "b", "-json"})
	require.NoError(t, err)
	assert.Equal(t, 2*time.Second, cfg.Timeout)
	assert.True(t, cfg.json)
	assert.Equal(t, []string{"a", "b"}, cfg.targets)
}

func TestParseArgsDoubleDashEndsFlags(t *testing.T) {
	cfg, err := parseArgs([]string{"a", "--", "-k", "b"})
	require.NoError(t, err)
	assert.False(t, cfg.Insecure)
	assert.Equal(t, []string{"a", "-k", "b"}, cfg.targets)
}

func TestParseArgsDefaults(t *testing.T) {
	cfg, err := parseArgs(nil)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, cfg.Timeout)
	assert.False(t, cfg.Insecure)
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
	printer{w: &buf}.print(probe.Result{Target: "example.com", Verdict: probe.PQC, Group: "X25519MLKEM768", Version: "TLS 1.3"})
	assert.Equal(t, "PQC    example.com (X25519MLKEM768, TLS 1.3)\n", buf.String())
}

func TestPrinterColor(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(probe.Result{Target: "example.com", Verdict: probe.PQC, Group: "X25519MLKEM768", Version: "TLS 1.3"})
	assert.Equal(t, "\x1b[1;33mPQC   \x1b[0m \x1b[1mexample.com\x1b[0m \x1b[2m(X25519MLKEM768, TLS 1.3)\x1b[0m\n", buf.String())
}

func TestPrinterNotPQCIsPlainYellow(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(probe.Result{Target: "example.com", Verdict: probe.NotPQC, Group: "X25519", Version: "TLS 1.3"})
	assert.True(t, strings.HasPrefix(buf.String(), "\x1b[33mNO PQC\x1b[0m"))
}

func TestPrinterErrorIsDimYellow(t *testing.T) {
	var buf bytes.Buffer
	printer{w: &buf, color: true}.print(probe.Result{Target: "example.com", Verdict: probe.Error, Err: "boom"})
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
