// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

// Package pi provides Rampart's Pi coding agent extension.
package pi

import (
	_ "embed"

	"github.com/peg/rampart/internal/plugin"
)

//go:embed rampart.js
var source []byte

// Extension is the Pi bridge template.
var Extension = plugin.Template{
	Name:   "Pi",
	Header: "// Rampart Pi policy gate\n// Managed by rampart setup pi; template v1.\n",
	Source: source,
}
