package view

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bschaatsbergen/quack/internal/probe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	pqcResult    = probe.Result{Target: "example.com", Addr: "example.com:443", Verdict: probe.PQC, Group: "X25519MLKEM768", Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"}
	notPQCResult = probe.Result{Target: "example.com", Addr: "example.com:443", Verdict: probe.NotPQC, Group: "X25519", Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"}
	errResult    = probe.Result{Target: "example.com", Addr: "example.com:443", Verdict: probe.Error, Err: "timed out"}
)

// plain returns a human view without color, and its output buffers
func plain() (*human, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	return newHuman(&stdout, &stderr), &stdout, &stderr
}

// colored returns a human view with color forced on, and its output buffers
func colored() (*human, *bytes.Buffer, *bytes.Buffer) {
	h, stdout, stderr := plain()
	h.out, h.err = true, true
	return h, stdout, stderr
}

// jsonLines decodes every line of b as a JSON object
func jsonLines(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for line := range strings.Lines(b.String()) {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m), line)
		lines = append(lines, m)
	}
	return lines
}

// jsonLine decodes b, which must hold exactly one JSON line, and drops the
// time key so the rest compares deterministically
func jsonLine(t *testing.T, b *bytes.Buffer) map[string]any {
	t.Helper()
	lines := jsonLines(t, b)
	require.Len(t, lines, 1)
	ts, ok := lines[0]["time"].(string)
	require.True(t, ok, "missing time")
	_, err := time.Parse(time.RFC3339Nano, ts)
	require.NoError(t, err)
	delete(lines[0], "time")
	return lines[0]
}

// New

func TestNewHuman(t *testing.T) {
	assert.IsType(t, &human{}, New(Human, &bytes.Buffer{}, &bytes.Buffer{}))
}

func TestNewJSON(t *testing.T) {
	assert.IsType(t, &jsonView{}, New(JSON, &bytes.Buffer{}, &bytes.Buffer{}))
}

func TestNewUnknownKindPanics(t *testing.T) {
	assert.Panics(t, func() { New(Kind(42), &bytes.Buffer{}, &bytes.Buffer{}) })
}

// painter

func TestPainterOffLeavesTextAlone(t *testing.T) {
	assert.Equal(t, "duck", painter(false).paint(yellow, "duck"))
}

func TestPainterOnWrapsText(t *testing.T) {
	assert.Equal(t, "\x1b[33mduck\x1b[0m", painter(true).paint(yellow, "duck"))
}

func TestNewPainterOffForNonTerminal(t *testing.T) {
	assert.False(t, bool(newPainter(&bytes.Buffer{})))
}

// human

func TestHumanResultPQC(t *testing.T) {
	h, stdout, _ := plain()
	h.Result(pqcResult)
	assert.Equal(t, "PQC    example.com (X25519MLKEM768, TLS 1.3)\n", stdout.String())
}

func TestHumanResultNotPQC(t *testing.T) {
	h, stdout, _ := plain()
	h.Result(notPQCResult)
	assert.Equal(t, "NO PQC example.com (X25519, TLS 1.3)\n", stdout.String())
}

func TestHumanResultError(t *testing.T) {
	h, stdout, _ := plain()
	h.Result(errResult)
	assert.Equal(t, "ERROR  example.com timed out\n", stdout.String())
}

func TestHumanResultPQCIsBoldYellow(t *testing.T) {
	h, stdout, _ := colored()
	h.Result(pqcResult)
	assert.Equal(t, "\x1b[1;33mPQC   \x1b[0m \x1b[1mexample.com\x1b[0m \x1b[2m(X25519MLKEM768, TLS 1.3)\x1b[0m\n", stdout.String())
}

func TestHumanResultNotPQCIsYellow(t *testing.T) {
	h, stdout, _ := colored()
	h.Result(notPQCResult)
	assert.True(t, strings.HasPrefix(stdout.String(), "\x1b[33mNO PQC\x1b[0m"))
}

func TestHumanResultErrorIsDimYellow(t *testing.T) {
	h, stdout, _ := colored()
	h.Result(errResult)
	assert.True(t, strings.HasPrefix(stdout.String(), "\x1b[2;33mERROR \x1b[0m"))
}

func TestHumanHelp(t *testing.T) {
	h, stdout, _ := plain()
	h.Help("usage: quack\n")
	assert.Equal(t, Duck+"\nusage: quack\n", stdout.String())
}

func TestHumanHelpColorsDuck(t *testing.T) {
	h, stdout, _ := colored()
	h.Help("")
	assert.True(t, strings.HasPrefix(stdout.String(), "\x1b[33m"+Duck+"\x1b[0m"))
}

func TestHumanHelpColorsHeadings(t *testing.T) {
	h, stdout, _ := colored()
	h.Help("usage: quack\nflags:\nexit status:\n  0  every target is PQC\n")
	for _, heading := range []string{"usage:", "flags:", "exit status:"} {
		assert.Contains(t, stdout.String(), "\x1b[1;33m"+heading+"\x1b[0m")
	}
}

func TestHumanVersion(t *testing.T) {
	h, stdout, _ := plain()
	h.Version("v1.2.3")
	assert.Equal(t, "quack v1.2.3\n", stdout.String())
}

func TestHumanVersionColorsName(t *testing.T) {
	h, stdout, _ := colored()
	h.Version("v1.2.3")
	assert.Equal(t, "\x1b[1;33mquack\x1b[0m v1.2.3\n", stdout.String())
}

func TestHumanQuack(t *testing.T) {
	h, stdout, _ := plain()
	h.Quack()
	assert.Equal(t, Duck+"\nquack! "+QuackReply+"\n", stdout.String())
}

func TestHumanErrorGoesToStderr(t *testing.T) {
	h, stdout, stderr := plain()
	h.Error(errors.New("boom"))
	assert.Empty(t, stdout.String())
	assert.Equal(t, "quack: boom\nrun quack -h for usage\n", stderr.String())
}

func TestHumanErrorIsYellow(t *testing.T) {
	h, _, stderr := colored()
	h.Error(errors.New("boom"))
	assert.True(t, strings.HasPrefix(stderr.String(), "\x1b[1;33mquack:\x1b[0m boom\n"))
}

func TestHumanLoggerDiscardsWithoutDebug(t *testing.T) {
	h, _, stderr := plain()
	h.Logger(false).Debug("hidden")
	assert.Empty(t, stderr.String())
}

func TestHumanLoggerWritesToStderr(t *testing.T) {
	h, stdout, stderr := plain()
	h.Logger(true).Debug("shown")
	assert.Empty(t, stdout.String())
	assert.Contains(t, stderr.String(), " DEBUG shown\n")
}

// json

func TestJSONResultPQC(t *testing.T) {
	var stdout bytes.Buffer
	newJSON(&stdout, &bytes.Buffer{}).Result(pqcResult)
	assert.Equal(t, map[string]any{
		"level": "INFO", "msg": "result",
		"target": "example.com", "addr": "example.com:443", "verdict": "pqc",
		"group": "X25519MLKEM768", "tls_version": "TLS 1.3", "cipher": "TLS_AES_128_GCM_SHA256",
	}, jsonLine(t, &stdout))
}

func TestJSONResultErrorIsErrorLevel(t *testing.T) {
	var stdout bytes.Buffer
	newJSON(&stdout, &bytes.Buffer{}).Result(errResult)
	assert.Equal(t, map[string]any{
		"level": "ERROR", "msg": "result",
		"target": "example.com", "addr": "example.com:443", "verdict": "error", "error": "timed out",
	}, jsonLine(t, &stdout))
}

func TestJSONHelp(t *testing.T) {
	var stdout bytes.Buffer
	newJSON(&stdout, &bytes.Buffer{}).Help("usage: quack\n")
	assert.Equal(t, map[string]any{"level": "INFO", "msg": "help", "usage": "usage: quack\n"}, jsonLine(t, &stdout))
}

func TestJSONVersion(t *testing.T) {
	var stdout bytes.Buffer
	newJSON(&stdout, &bytes.Buffer{}).Version("v1.2.3")
	assert.Equal(t, map[string]any{"level": "INFO", "msg": "version", "version": "v1.2.3"}, jsonLine(t, &stdout))
}

func TestJSONQuack(t *testing.T) {
	var stdout bytes.Buffer
	newJSON(&stdout, &bytes.Buffer{}).Quack()
	assert.Equal(t, map[string]any{"level": "INFO", "msg": "quack! " + QuackReply}, jsonLine(t, &stdout))
}

func TestJSONErrorGoesToStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	newJSON(&stdout, &stderr).Error(errors.New("boom"))
	assert.Empty(t, stdout.String())
	assert.Equal(t, map[string]any{"level": "ERROR", "msg": "boom"}, jsonLine(t, &stderr))
}

func TestJSONLoggerDiscardsWithoutDebug(t *testing.T) {
	var stderr bytes.Buffer
	newJSON(&bytes.Buffer{}, &stderr).Logger(false).Debug("hidden")
	assert.Empty(t, stderr.String())
}

func TestJSONLoggerWritesDebugJSONToStderr(t *testing.T) {
	var stdout, stderr bytes.Buffer
	newJSON(&stdout, &stderr).Logger(true).Debug("shown", "key", "value")
	assert.Empty(t, stdout.String())
	assert.Equal(t, map[string]any{"level": "DEBUG", "msg": "shown", "key": "value"}, jsonLine(t, &stderr))
}

// logHandler

// logLine logs one record through a plain logHandler and returns the line
// without its leading timestamp
func logLine(t *testing.T, log func(*slog.Logger)) string {
	t.Helper()
	var b bytes.Buffer
	log(slog.New(newLogHandler(&b, false)))
	_, rest, ok := strings.Cut(b.String(), " ")
	require.True(t, ok)
	return rest
}

func TestLogHandlerFormatsLine(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Debug("hello", "n", 1) })
	assert.Equal(t, "DEBUG hello n=1\n", line)
}

func TestLogHandlerStartsWithTime(t *testing.T) {
	var b bytes.Buffer
	slog.New(newLogHandler(&b, false)).Info("x")
	assert.Regexp(t, `^\d\d:\d\d:\d\d\.\d{3} INFO x\n$`, b.String())
}

func TestLogHandlerQuotesValuesWithSpaces(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Info("m", "k", "a b") })
	assert.Equal(t, "INFO m k=\"a b\"\n", line)
}

func TestLogHandlerQuotesEmptyValues(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Info("m", "k", "") })
	assert.Equal(t, "INFO m k=\"\"\n", line)
}

func TestLogHandlerFormatsTimesAsRFC3339(t *testing.T) {
	ts := time.Date(2026, 12, 2, 17, 0, 0, 0, time.UTC)
	line := logLine(t, func(l *slog.Logger) { l.Info("m", "at", ts) })
	assert.Equal(t, "INFO m at=2026-12-02T17:00:00Z\n", line)
}

func TestLogHandlerKeepsWithAttrs(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.With("target", "x").Info("m", "k", 1) })
	assert.Equal(t, "INFO m target=x k=1\n", line)
}

func TestLogHandlerPrefixesGroups(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.WithGroup("g").Info("m", "k", 1) })
	assert.Equal(t, "INFO m g.k=1\n", line)
}

func TestLogHandlerFlattensGroupAttrs(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Info("m", slog.Group("g", "a", 1, "b", 2)) })
	assert.Equal(t, "INFO m g.a=1 g.b=2\n", line)
}

func TestLogHandlerInlinesUnnamedGroups(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Info("m", slog.Group("", "a", 1)) })
	assert.Equal(t, "INFO m a=1\n", line)
}

func TestLogHandlerSkipsEmptyAttrs(t *testing.T) {
	line := logLine(t, func(l *slog.Logger) { l.Info("m", slog.Attr{}) })
	assert.Equal(t, "INFO m\n", line)
}

func TestLogHandlerEmptyGroupNameIsNoop(t *testing.T) {
	h := newLogHandler(&bytes.Buffer{}, false)
	assert.Same(t, h, h.WithGroup(""))
}

func TestLogHandlerColors(t *testing.T) {
	var b bytes.Buffer
	slog.New(newLogHandler(&b, true)).Debug("hello", "k", "v")
	_, rest, _ := strings.Cut(b.String(), "\x1b[0m ")
	assert.Equal(t, "\x1b[33mDEBUG\x1b[0m \x1b[1mhello\x1b[0m \x1b[2mk=\x1b[0mv\n", rest)
}
