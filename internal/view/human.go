package view

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bschaatsbergen/quack/internal/probe"
)

// ANSI styles: everything is a shade of duck yellow, except bold and dim for
// emphasis
const (
	bold       = "1"
	dim        = "2"
	yellow     = "33"
	boldYellow = "1;33"
	dimYellow  = "2;33"
)

// painter colors text when enabled
type painter bool

// newPainter enables color only on a terminal, honoring NO_COLOR and
// TERM=dumb
func newPainter(w io.Writer) painter {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (p painter) paint(style, s string) string {
	if !p {
		return s
	}
	return "\x1b[" + style + "m" + s + "\x1b[0m"
}

type human struct {
	stdout, stderr io.Writer
	out, err       painter // color decisions per stream
}

func newHuman(stdout, stderr io.Writer) *human {
	return &human{stdout: stdout, stderr: stderr, out: newPainter(stdout), err: newPainter(stderr)}
}

func (h *human) Result(r probe.Result) {
	label, style, detail := "ERROR", dimYellow, r.Err
	switch r.Verdict {
	case probe.PQC:
		label, style, detail = "PQC", boldYellow, "("+r.Group+", "+r.Version+")"
	case probe.NotPQC:
		label, style, detail = "NO PQC", yellow, "("+r.Group+", "+r.Version+")"
	}
	fmt.Fprintf(h.stdout, "%s %s %s\n",
		h.out.paint(style, fmt.Sprintf("%-6s", label)),
		h.out.paint(bold, r.Target),
		h.out.paint(dim, detail))
}

// Help prints the duck and the usage, with its section headings in yellow
func (h *human) Help(usage string) {
	headings := strings.NewReplacer(
		"usage:", h.out.paint(boldYellow, "usage:"),
		"flags:", h.out.paint(boldYellow, "flags:"),
		"exit status:", h.out.paint(boldYellow, "exit status:"))
	fmt.Fprint(h.stdout, h.out.paint(yellow, Duck), "\n", headings.Replace(usage))
}

func (h *human) Version(version string) {
	fmt.Fprintln(h.stdout, h.out.paint(boldYellow, "quack"), version)
}

func (h *human) Quack() {
	fmt.Fprint(h.stdout, h.out.paint(yellow, Duck), "\n", h.out.paint(boldYellow, "quack!"), " ", QuackReply, "\n")
}

func (h *human) Error(err error) {
	fmt.Fprintln(h.stderr, h.err.paint(boldYellow, "quack:"), err)
	fmt.Fprintln(h.stderr, h.err.paint(dim, "run quack -h for usage"))
}

func (h *human) Logger(debug bool) *slog.Logger {
	if !debug {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(newLogHandler(h.stderr, h.err))
}
