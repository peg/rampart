// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");

package cli

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// legacyConsole reports whether w is a console whose output code page is not
// UTF-8.
func legacyConsole(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	var mode uint32
	if windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) != nil {
		return false
	}
	cp, err := windows.GetConsoleOutputCP()
	return err == nil && cp != 65001 // CP_UTF8
}
