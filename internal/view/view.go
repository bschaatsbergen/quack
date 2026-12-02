// Package view renders everything quack prints, for people or for machines
//
// Results, help, and the version go to stdout; errors and debug logs go to
// stderr
//
// A Human view colors all of it in duck yellow; a JSON view writes every line
// as a JSON object
package view

import (
	"io"
	"log/slog"

	"github.com/bschaatsbergen/quack/internal/probe"
)

// Kind selects a View implementation
type Kind int

// View kinds
const (
	Human Kind = iota
	JSON
)

// Duck heads the human help
const Duck = "    __\n___( o)>\n\\ <_. )\n `---'\n"

// QuackReply answers "quack quack"
const QuackReply = "100% post-quantum duck."

// View renders quack's output
type View interface {
	Result(r probe.Result)
	Help(usage string)
	Version(version string)
	Quack()
	Error(err error)
	// Logger returns a debug logger, or one that discards everything when
	// debug is off
	Logger(debug bool) *slog.Logger
}

// New returns the View of the given kind
func New(k Kind, stdout, stderr io.Writer) View {
	switch k {
	case Human:
		return newHuman(stdout, stderr)
	case JSON:
		return newJSON(stdout, stderr)
	default:
		panic("view: unknown kind")
	}
}
