// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");

package cli

import (
	"io"
	"os"
	"strings"
)

// isTerminal reports whether the file descriptor refers to a character device.
func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

var asciiGlyphs = strings.NewReplacer("✓", "[ok]", "⚠", "[warn]", "✗", "[fail]", "ℹ", "[info]", "💡 ", "")

// asciiWriter writes status glyphs as ASCII.
type asciiWriter struct{ w io.Writer }

func (a asciiWriter) Write(p []byte) (int, error) {
	if _, err := asciiGlyphs.WriteString(a.w, string(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// statusWriter returns w, or w with ASCII status glyphs when it is a console
// that prints them as "?" (Windows PowerShell 5.1 without a UTF-8 code page).
func statusWriter(w io.Writer) io.Writer {
	if legacyConsole(w) {
		return asciiWriter{w}
	}
	return w
}
