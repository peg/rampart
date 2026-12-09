// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

// Package opencode provides Rampart's experimental OpenCode policy plugin.
package opencode

import (
	_ "embed"

	"github.com/peg/rampart/internal/plugin"
)

//go:embed rampart.js
var source []byte

const ownershipHeader = "// Rampart OpenCode policy gate\n// Managed by rampart setup opencode; template v1.\n"

// Plugin is the OpenCode bridge template.
var Plugin = plugin.Template{Name: "OpenCode", Header: ownershipHeader, Source: source}

// Managed recognizes the versioned ownership header at the start of a file.
func Managed(data []byte) bool { return Plugin.Managed(data) }

// Render binds the embedded plugin to this Rampart executable.
func Render(binary string) ([]byte, error) { return Plugin.Render(binary) }
