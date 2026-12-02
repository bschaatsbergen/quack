package view

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// logHandler is a slog.Handler that writes one colored line per record:
//
//	15:04:05.000 DEBUG message key=value ...
//
// It logs every level; the human view only installs it when debugging
type logHandler struct {
	mu     *sync.Mutex
	w      io.Writer
	p      painter
	prefix string // group prefix, such as "a.b."
	attrs  string // attrs from WithAttrs, already formatted
}

func newLogHandler(w io.Writer, p painter) *logHandler {
	return &logHandler{mu: &sync.Mutex{}, w: w, p: p}
}

func (h *logHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(h.p.paint(dim, r.Time.Format("15:04:05.000")))
	b.WriteString(" ")
	b.WriteString(h.p.paint(yellow, r.Level.String()))
	b.WriteString(" ")
	b.WriteString(h.p.paint(bold, r.Message))
	b.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		h.appendAttr(&b, h.prefix, a)
		return true
	})
	b.WriteString("\n")

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var b strings.Builder
	b.WriteString(h.attrs)
	for _, a := range attrs {
		h.appendAttr(&b, h.prefix, a)
	}
	h2 := *h
	h2.attrs = b.String()
	return &h2
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	h2 := *h
	h2.prefix += name + "."
	return &h2
}

func (h *logHandler) appendAttr(b *strings.Builder, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, ga := range a.Value.Group() {
			h.appendAttr(b, prefix, ga)
		}
		return
	}
	b.WriteString(" ")
	b.WriteString(h.p.paint(dim, prefix+a.Key+"="))
	b.WriteString(formatValue(a.Value))
}

// formatValue renders a value like slog's TextHandler: quoted only when it
// is empty or contains spaces, quotes, or equals signs
func formatValue(v slog.Value) string {
	s := v.String()
	if v.Kind() == slog.KindTime {
		s = v.Time().Format(time.RFC3339)
	}
	if s == "" || strings.ContainsAny(s, " \t\n\"=") {
		return strconv.Quote(s)
	}
	return s
}
