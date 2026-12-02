package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
	"github.com/bschaatsbergen/quack/internal/tlstest"
	"github.com/bschaatsbergen/quack/internal/view"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runQuack(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return runQuackStdin(t, "", args...)
}

func runQuackStdin(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(t.Context(), args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// requireJSONLines fails unless every line of s is a JSON object, and returns
// the objects
func requireJSONLines(t *testing.T, s string) []map[string]any {
	t.Helper()
	require.NotEmpty(t, s)
	var lines []map[string]any
	for line := range strings.Lines(s) {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m), line)
		lines = append(lines, m)
	}
	return lines
}

// exit status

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

// human output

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

func TestRunWithoutDebugLogsNothing(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", tlstest.Server(t))
	assert.Empty(t, stderr)
}

// help, version, errors, easter egg

func TestRunShortHelp(t *testing.T) {
	code, stdout, stderr := runQuack(t, "-h")
	assert.Equal(t, 0, code)
	assert.Equal(t, view.Duck+"\n"+usage, stdout)
	assert.Empty(t, stderr)
}

func TestRunLongHelp(t *testing.T) {
	code, stdout, _ := runQuack(t, "--help")
	assert.Equal(t, 0, code)
	assert.Equal(t, view.Duck+"\n"+usage, stdout)
}

func TestRunHelpAfterTarget(t *testing.T) {
	code, stdout, _ := runQuack(t, "example.com", "-h")
	assert.Equal(t, 0, code)
	assert.Equal(t, view.Duck+"\n"+usage, stdout)
}

func TestRunWithoutTargetsPrintsHelp(t *testing.T) {
	_, stdout, stderr := runQuack(t)
	assert.Equal(t, view.Duck+"\n"+usage, stdout)
	assert.Empty(t, stderr)
}

func TestRunWithoutTargetsExitsTwo(t *testing.T) {
	code, _, _ := runQuack(t)
	assert.Equal(t, 2, code)
}

func TestRunPrintsVersion(t *testing.T) {
	code, stdout, _ := runQuack(t, "-version")
	assert.Equal(t, 0, code)
	assert.Equal(t, "quack dev\n", stdout)
}

func TestRunUnknownFlagExitsTwo(t *testing.T) {
	code, _, _ := runQuack(t, "-nope")
	assert.Equal(t, 2, code)
}

func TestRunUnknownFlagNamesIt(t *testing.T) {
	_, stdout, stderr := runQuack(t, "-nope")
	assert.Empty(t, stdout)
	assert.Equal(t, "quack: flag provided but not defined: -nope\nrun quack -h for usage\n", stderr)
}

func TestRunFlagAfterTarget(t *testing.T) {
	code, _, _ := runQuack(t, tlstest.Server(t, tls.X25519MLKEM768), "-k")
	assert.Equal(t, 0, code)
}

func TestRunQuackQuackAnswers(t *testing.T) {
	code, stdout, _ := runQuack(t, "quack")
	assert.Equal(t, 0, code)
	assert.Equal(t, view.Duck+"\nquack! "+view.QuackReply+"\n", stdout)
}

func TestRunQuackWithPortIsATarget(t *testing.T) {
	_, stdout, _ := runQuack(t, "-t", "50ms", "quack:1")
	assert.True(t, strings.HasPrefix(stdout, "ERROR  quack:1 "))
}

func TestRunQuackAmongTargetsIsATarget(t *testing.T) {
	_, stdout, _ := runQuack(t, "-t", "50ms", "quack", "https://")
	assert.True(t, strings.HasPrefix(stdout, "ERROR  quack "))
}

// -debug

func TestRunDebugLogsHandshake(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519MLKEM768))
	assert.Contains(t, stderr, " DEBUG tls handshake complete ")
	assert.Contains(t, stderr, " group=X25519MLKEM768")
}

func TestRunDebugLogsPeerCertificate(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t))
	assert.Contains(t, stderr, " DEBUG peer certificate ")
	assert.Contains(t, stderr, ` subject="CN=`+tlstest.CommonName+`"`)
}

func TestRunDebugLogsFailedProbe(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519))
	assert.Regexp(t, `DEBUG tls handshake failed target=\S+ probe=post-quantum `, stderr)
}

func TestRunDebugLogsVerdict(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-debug", tlstest.Server(t, tls.X25519))
	assert.Contains(t, stderr, " verdict=not-pqc")
}

func TestRunDebugKeepsStdoutClean(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-debug", addr)
	assert.Equal(t, "PQC    "+addr+" (X25519MLKEM768, TLS 1.3)\n", stdout)
}

// -json makes everything JSON

func TestRunJSONResult(t *testing.T) {
	addr := tlstest.Server(t, tls.X25519MLKEM768)
	_, stdout, _ := runQuack(t, "-k", "-json", addr)
	lines := requireJSONLines(t, stdout)
	require.Len(t, lines, 1)
	assert.Equal(t, addr, lines[0]["target"])
	assert.Equal(t, "pqc", lines[0]["verdict"])
	assert.Equal(t, "X25519MLKEM768", lines[0]["group"])
}

func TestRunJSONResultPerTarget(t *testing.T) {
	_, stdout, _ := runQuack(t, "-k", "-json", tlstest.Server(t), tlstest.Server(t, tls.X25519))
	assert.Len(t, requireJSONLines(t, stdout), 2)
}

func TestRunJSONHelp(t *testing.T) {
	_, stdout, _ := runQuack(t, "-json", "-h")
	assert.Equal(t, usage, requireJSONLines(t, stdout)[0]["usage"])
}

func TestRunJSONWithoutTargetsPrintsHelp(t *testing.T) {
	_, stdout, _ := runQuack(t, "-json")
	assert.Equal(t, "help", requireJSONLines(t, stdout)[0]["msg"])
}

func TestRunJSONVersion(t *testing.T) {
	_, stdout, _ := runQuack(t, "-json", "-version")
	assert.Equal(t, "dev", requireJSONLines(t, stdout)[0]["version"])
}

func TestRunJSONQuack(t *testing.T) {
	_, stdout, _ := runQuack(t, "-json", "quack")
	assert.Equal(t, "quack! "+view.QuackReply, requireJSONLines(t, stdout)[0]["msg"])
}

func TestRunJSONFlagError(t *testing.T) {
	_, _, stderr := runQuack(t, "-json", "-nope")
	assert.Equal(t, "flag provided but not defined: -nope", requireJSONLines(t, stderr)[0]["msg"])
}

func TestRunJSONFlagErrorBeforeJSONFlag(t *testing.T) {
	_, _, stderr := runQuack(t, "-nope", "--json")
	assert.Equal(t, "ERROR", requireJSONLines(t, stderr)[0]["level"])
}

func TestRunJSONDebugLogsAreJSON(t *testing.T) {
	_, _, stderr := runQuack(t, "-k", "-json", "-debug", tlstest.Server(t))
	for _, line := range requireJSONLines(t, stderr) {
		assert.Equal(t, "DEBUG", line["level"])
	}
}

func TestRunJSONDebugLogsCarryTarget(t *testing.T) {
	addr := tlstest.Server(t)
	_, _, stderr := runQuack(t, "-k", "-json", "-debug", addr)
	lines := requireJSONLines(t, stderr)
	assert.Equal(t, addr, lines[len(lines)-1]["target"])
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

func TestIsJSONFlag(t *testing.T) {
	for _, arg := range []string{"-json", "--json", "-json=true", "--json=true"} {
		assert.True(t, isJSONFlag(arg), arg)
	}
}

func TestIsJSONFlagRejectsOthers(t *testing.T) {
	for _, arg := range []string{"json", "-json=false", "-jsonx", "example.com"} {
		assert.False(t, isJSONFlag(arg), arg)
	}
}

// stdin

func TestExpandStdinReplacesDash(t *testing.T) {
	got, err := expandStdin([]string{"a", "-", "d"}, strings.NewReader("b\nc\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d"}, got)
}

func TestExpandStdinSkipsBlankAndCommentLines(t *testing.T) {
	got, err := expandStdin([]string{"-"}, strings.NewReader("\n# hosts\n  a  \n\n#b\nhttps://c/#frag\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "https://c/#frag"}, got)
}

func TestExpandStdinReadsOnce(t *testing.T) {
	got, err := expandStdin([]string{"-", "-"}, strings.NewReader("a\n"))
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, got)
}

func TestExpandStdinRejectsEmptyInput(t *testing.T) {
	_, err := expandStdin([]string{"-"}, strings.NewReader("# nothing\n"))
	assert.EqualError(t, err, "no targets on stdin")
}

func TestExpandStdinReportsReadErrors(t *testing.T) {
	_, err := expandStdin([]string{"-"}, iotest.ErrReader(errors.New("boom")))
	assert.EqualError(t, err, "reading stdin: boom")
}

func TestRunReadsTargetsFromStdin(t *testing.T) {
	pq, classical := tlstest.Server(t, tls.X25519MLKEM768), tlstest.Server(t, tls.X25519)
	code, stdout, _ := runQuackStdin(t, pq+"\n"+classical+"\n", "-k", "-")
	assert.Equal(t, 1, code)
	assert.Regexp(t, `^PQC .*\nNO PQC `, stdout)
}

func TestRunEmptyStdinExitsTwo(t *testing.T) {
	code, stdout, stderr := runQuackStdin(t, "", "-")
	assert.Equal(t, 2, code)
	assert.Empty(t, stdout)
	assert.Contains(t, stderr, "no targets on stdin")
}

// checkAll

func TestCheckAllKeepsTargetOrder(t *testing.T) {
	results := checkAll(t.Context(), []string{"a", "b", "c"}, 2, func(target string) probe.Result {
		return probe.Result{Target: target}
	})
	assert.Equal(t, []string{"a", "b", "c"}, []string{results[0].Target, results[1].Target, results[2].Target})
}

func TestCheckAllRespectsLimit(t *testing.T) {
	var inFlight, peak atomic.Int32
	checkAll(t.Context(), make([]string, 20), 3, func(string) probe.Result {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		inFlight.Add(-1)
		return probe.Result{}
	})
	assert.LessOrEqual(t, peak.Load(), int32(3))
}

func TestCheckAllStillChecksWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var calls atomic.Int32
	checkAll(ctx, make([]string, 5), 1, func(string) probe.Result {
		calls.Add(1)
		return probe.Result{}
	})
	assert.Equal(t, int32(5), calls.Load())
}

func TestParseArgsDefaultLimit(t *testing.T) {
	cfg, err := parseArgs(nil)
	require.NoError(t, err)
	assert.Equal(t, 16, cfg.limit)
}

func TestParseArgsLimit(t *testing.T) {
	cfg, err := parseArgs([]string{"-c", "4", "a"})
	require.NoError(t, err)
	assert.Equal(t, 4, cfg.limit)
}

func TestParseArgsRejectsZeroLimit(t *testing.T) {
	_, err := parseArgs([]string{"-c", "0", "a"})
	assert.EqualError(t, err, "-c must be at least 1, got 0")
}

func TestParseArgsRejectsLimitAfterDoubleDash(t *testing.T) {
	_, err := parseArgs([]string{"-c", "0", "--", "a"})
	assert.Error(t, err)
}

func TestRunWithLimitOne(t *testing.T) {
	code, _, _ := runQuack(t, "-k", "-c", "1", tlstest.Server(t), tlstest.Server(t))
	assert.Equal(t, 0, code)
}

// buildVersion

func TestBuildVersionPrefersLinkerValue(t *testing.T) {
	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"
	assert.Equal(t, "v1.2.3", buildVersion())
}
