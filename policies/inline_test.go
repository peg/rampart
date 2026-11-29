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

package policies

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestInlineTests runs the tests block of every policy file in this
// directory. Each file's tests must pass on the file alone, as
// `rampart test <file>` loads it, and on each OS as Rampart composes it:
// standard with that OS's rules, plus the file when it is an overlay or pack.
func TestInlineTests(t *testing.T) {
	var files []string
	for _, pattern := range []string{"*.yaml", "community/*.yaml", "examples/*.yaml"} {
		matches, err := filepath.Glob(pattern)
		require.NoError(t, err)
		files = append(files, matches...)
	}
	require.NotEmpty(t, files)
	for _, path := range files {
		t.Run(filepath.ToSlash(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			var cfg engine.Config
			dec := yaml.NewDecoder(bytes.NewReader(data))
			dec.KnownFields(true)
			require.NoError(t, dec.Decode(&cfg))
			require.NotEmpty(t, cfg.Tests, "%s has no inline tests", path)
			run := func(how string, docs ...engine.EmbeddedDoc) {
				eng, err := engine.New(engine.NewEmbeddedStore(func() ([]engine.EmbeddedDoc, error) { return docs, nil }, nil), nil)
				require.NoError(t, err, how)
				for _, r := range engine.RunTests(eng, &engine.TestSuite{Tests: cfg.Tests}) {
					if r.Error != nil || !r.Passed {
						t.Errorf("%s, %s: %q: got %s (%s), want %s %v", path, how, r.Case.Name, r.Decision.Action, r.Decision.Message, r.Case.Expect, r.Error)
					}
				}
			}
			name := strings.TrimSuffix(filepath.Base(path), ".yaml")
			run("alone", engine.EmbeddedDoc{Name: name, Data: data})
			if strings.HasPrefix(filepath.ToSlash(path), "examples/") || name == "monitor" {
				return // complete policies, not layered on standard
			}
			for _, goos := range []string{"linux", "darwin", "windows"} {
				if (name == "windows" || name == "macos") && osRules[goos] != path {
					continue
				}
				standard, err := ProfileFor("standard", goos)
				require.NoError(t, err)
				docs := []engine.EmbeddedDoc{{Name: "standard", Data: standard}}
				if name != "standard" && name != "windows" && name != "macos" {
					docs = append(docs, engine.EmbeddedDoc{Name: name, Data: data})
				}
				run("on standard for "+goos, docs...)
			}
		})
	}
}
