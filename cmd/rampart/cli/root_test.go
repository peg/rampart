// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPrintsErrorOnlySilencesBareExitCodes(t *testing.T) {
	if printsError(exitCodeError{code: 2}) {
		t.Error("a bare exit code should stay silent")
	}
	wrapped := fmt.Errorf("schtasks /Create: %w", exitCodeError{code: 1})
	if !printsError(wrapped) || ExitCode(wrapped) != 1 {
		t.Error("a wrapped exit code must be printed and keep its code")
	}
	if !printsError(errors.New("plain")) {
		t.Error("a plain error must be printed")
	}
}

// Root help leads with local models and the commands a new user runs first.
func TestRootHelpLeadsWithLocalModels(t *testing.T) {
	var out bytes.Buffer
	cmd := NewRootCmd(context.Background(), &out, &out)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	if !strings.HasPrefix(help, "Guard AI coding agents running on local models\n") {
		t.Fatalf("help does not lead with local models:\n%s", help)
	}
	start := strings.Index(help, "Start here\n")
	setup := strings.Index(help, "\nSetup\n")
	if start < 0 || setup < start {
		t.Fatalf("Start here group must come first:\n%s", help)
	}
	for _, name := range []string{"protect", "launch", "verify", "status"} {
		if i := strings.Index(help, "\n  "+name+" "); i < start || i > setup {
			t.Errorf("%s is not in the Start here group:\n%s", name, help)
		}
	}
	for _, sub := range cmd.Commands() {
		if sub.Hidden && strings.Contains(help, "\n  "+sub.Name()+" ") {
			t.Errorf("hidden command %s is listed", sub.Name())
		}
	}
}

// Merged commands keep their old names working but out of help listings.
func TestMergedCommandsKeepHiddenOldNames(t *testing.T) {
	for _, tc := range []struct {
		old    []string
		want   string
		parent []string // whose help must not list old[len(parent)]
	}{
		{[]string{"audit", "tail"}, "rampart audit tail", nil},
		{[]string{"audit", "verify"}, "rampart audit verify", nil},
		{[]string{"inventory"}, "rampart status", nil},
		{[]string{"policy", "lint"}, "rampart policy check", []string{"policy"}},
		{[]string{"pending"}, "rampart pending", nil},
		{[]string{"upgrade"}, "rampart upgrade", nil},
		{[]string{"token", "show"}, "rampart token show", nil},
	} {
		var out bytes.Buffer
		root := NewRootCmd(context.Background(), &out, &out)
		cmd, _, err := root.Find(tc.old)
		if err != nil || cmd.CommandPath() != tc.want {
			t.Errorf("%v resolved to %v (err %v), want %s", tc.old, cmd.CommandPath(), err, tc.want)
		}
		root.SetArgs(append(append([]string{}, tc.parent...), "--help"))
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		if name := tc.old[len(tc.parent)]; strings.Contains(out.String(), "\n  "+name+" ") {
			t.Errorf("%s is listed in %v help", name, tc.parent)
		}
	}
}
