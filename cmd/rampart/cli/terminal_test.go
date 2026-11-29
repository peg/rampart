// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");

package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPipeIsNotTerminal(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()

	if isTerminal(reader) {
		t.Fatal("pipe reported as a terminal")
	}
}

func TestStatusWriterFallsBackToASCII(t *testing.T) {
	var b strings.Builder
	if statusWriter(&b) != io.Writer(&b) {
		t.Fatal("a buffer is not a console and must be left alone")
	}
	fmt.Fprint(asciiWriter{&b}, "✓ a\n⚠ b\n✗ c\nℹ d\n    💡 Try this: e\n")
	if want := "[ok] a\n[warn] b\n[fail] c\n[info] d\n    Try this: e\n"; b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}
