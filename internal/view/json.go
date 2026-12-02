package view

import (
	"io"
	"log/slog"

	"github.com/bschaatsbergen/quack/internal/probe"
)

// jsonView writes every line as a JSON object through slog's JSON handler,
// so results, help, errors, and debug logs share one envelope:
// {"time":...,"level":...,"msg":...,...}
type jsonView struct {
	stdout, stderr io.Writer
	out            *slog.Logger
}

func newJSON(stdout, stderr io.Writer) *jsonView {
	return &jsonView{stdout: stdout, stderr: stderr, out: newJSONLogger(stdout, slog.LevelInfo)}
}

func newJSONLogger(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
}

func (v *jsonView) Result(r probe.Result) {
	attrs := []any{"target", r.Target, "verdict", string(r.Verdict)}
	for _, f := range [...]struct{ key, value string }{
		{"addr", r.Addr},
		{"group", r.Group},
		{"tls_version", r.Version},
		{"cipher", r.Cipher},
		{"error", r.Err},
	} {
		if f.value != "" {
			attrs = append(attrs, f.key, f.value)
		}
	}
	if r.Verdict == probe.Error {
		v.out.Error("result", attrs...)
		return
	}
	v.out.Info("result", attrs...)
}

func (v *jsonView) Help(usage string) {
	v.out.Info("help", "usage", usage)
}

func (v *jsonView) Version(version string) {
	v.out.Info("version", "version", version)
}

func (v *jsonView) Quack() {
	v.out.Info("quack! " + QuackReply)
}

func (v *jsonView) Error(err error) {
	newJSONLogger(v.stderr, slog.LevelInfo).Error(err.Error())
}

func (v *jsonView) Logger(debug bool) *slog.Logger {
	if !debug {
		return slog.New(slog.DiscardHandler)
	}
	return newJSONLogger(v.stderr, slog.LevelDebug)
}
