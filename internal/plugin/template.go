// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

// Package plugin renders the dependency-free JavaScript bridges Rampart
// installs into agents that load plugins from a directory.
package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
)

// Template is an embedded bridge with an ownership header and one
// __RAMPART_BINARY_JSON__ placeholder for the Rampart executable.
type Template struct {
	Name   string // agent name for error messages
	Header string // versioned ownership header the file must start with
	Source []byte
}

// Managed recognizes the versioned ownership header at the start of a file.
// A same-name file or an incidental mention of Rampart is not ownership.
func (t Template) Managed(data []byte) bool {
	return bytes.HasPrefix(data, []byte(t.Header))
}

// Render binds the bridge to this Rampart executable. JSON encoding keeps
// paths with spaces, quotes, and JavaScript metacharacters intact.
func (t Template) Render(binary string) ([]byte, error) {
	if !filepath.IsAbs(binary) {
		return nil, fmt.Errorf("%s plugin requires an absolute Rampart executable path", t.Name)
	}
	placeholder := []byte("__RAMPART_BINARY_JSON__")
	if bytes.Count(t.Source, placeholder) != 1 || !t.Managed(t.Source) {
		return nil, fmt.Errorf("invalid embedded %s plugin template", t.Name)
	}
	encoded, err := json.Marshal(binary)
	if err != nil {
		return nil, fmt.Errorf("encode %s executable binding: %w", t.Name, err)
	}
	return bytes.Replace(t.Source, placeholder, encoded, 1), nil
}
