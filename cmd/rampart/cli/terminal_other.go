// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");

//go:build !windows

package cli

import "io"

func legacyConsole(io.Writer) bool { return false }
