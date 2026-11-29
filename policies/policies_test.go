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
	"os"
	"path/filepath"
	"testing"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestEmbeddedPoliciesParse(t *testing.T) {
	for _, profile := range ProfileNames {
		t.Run(profile, func(t *testing.T) {
			data, err := FS.ReadFile(profile + ".yaml")
			require.NoError(t, err, "read embedded %s.yaml", profile)
			require.NotEmpty(t, data)

			var cfg engine.Config
			err = yaml.Unmarshal(data, &cfg)
			require.NoError(t, err, "parse %s.yaml", profile)

			assert.Equal(t, "1", cfg.Version)
			assert.NotEmpty(t, cfg.Policies, "profile %s should have policies", profile)

			for _, p := range cfg.Policies {
				assert.NotEmpty(t, p.Name, "policy should have a name")
				assert.NotEmpty(t, p.Rules, "policy %s should have rules", p.Name)
			}
		})
	}
}

// layered loads the standard profile for goos with overlay profiles installed
// in a policy directory, the way the hook and serve load them.
func layered(t *testing.T, goos string, overlays ...string) *engine.Engine {
	t.Helper()
	dir := t.TempDir()
	standard, err := ProfileFor("standard", goos)
	require.NoError(t, err)
	primary := filepath.Join(dir, "standard.yaml")
	require.NoError(t, os.WriteFile(primary, standard, 0o600))
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.Mkdir(policyDir, 0o700))
	for _, name := range overlays {
		data, err := ProfileFor(name, goos)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(policyDir, name+".yaml"), data, 0o600))
	}
	eng, err := engine.New(engine.NewMultiStore(primary, policyDir, nil), nil)
	require.NoError(t, err)
	return eng
}

func TestRetiredProfileNamesLoadTheirReplacement(t *testing.T) {
	for old, want := range map[string]string{"yolo": "monitor", "research-agent": "standard", "mcp-server": "standard", "block-prompt-injection": "standard", "production-guard": "guard"} {
		to, notice := Alias(old)
		assert.Equal(t, want, to)
		assert.Contains(t, notice, "deprecated")
		got, err := ProfileFor(old, "linux")
		require.NoError(t, err)
		expected, err := ProfileFor(want, "linux")
		require.NoError(t, err)
		assert.Equal(t, expected, got, old)
	}
	to, notice := Alias("standard")
	assert.Equal(t, "standard", to)
	assert.Empty(t, notice)
}

// A profile written out on its own decides every corpus case as the loader's
// standard + overlay does, so it never lacks standard's rules.
func TestStandaloneOverlayMatchesLayered(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "corpus.yaml"))
	require.NoError(t, err)
	var cases []struct {
		Tool, Command string
		Params        map[string]any
	}
	require.NoError(t, yaml.Unmarshal(raw, &cases))
	cases = append(cases,
		struct {
			Tool, Command string
			Params        map[string]any
		}{Tool: "some_new_tool"},
		struct {
			Tool, Command string
			Params        map[string]any
		}{Command: "frobnicate --x"})
	for name := range overlays {
		for _, goos := range []string{"linux", "windows", "darwin"} {
			data, err := StandaloneFor(name, goos)
			require.NoError(t, err)
			alone, err := engine.New(engine.NewMemoryStore(data, name+".yaml"), nil)
			require.NoError(t, err)
			both := layered(t, goos, name)
			for _, tc := range cases {
				tool, params := tc.Tool, tc.Params
				if tool == "" {
					tool = "exec"
				}
				if tc.Command != "" {
					params = map[string]any{"command": tc.Command}
				}
				call := engine.ToolCall{Agent: "openclaw:main", Tool: tool, Params: params}
				assert.Equal(t, both.Evaluate(call).Action, alone.Evaluate(call).Action, "%s on %s: %s %v", name, goos, tool, params)
			}
		}
	}
}

// A pack only adds rules: it never allows, so on top of any mode it can deny
// or ask for more and never let through what the mode blocks.
func TestPacksOnlyAddRules(t *testing.T) {
	require.NotEmpty(t, PackNames)
	for _, name := range PackNames {
		data, err := ProfileFor(name, "linux")
		require.NoError(t, err)
		cfg, err := engine.NewMemoryStore(data, name+".yaml").Load()
		require.NoError(t, err, name)
		assert.Contains(t, []string{"", "allow"}, cfg.DefaultAction, name)
		for _, p := range cfg.Policies {
			for _, r := range p.Rules {
				assert.NotEqual(t, "allow", r.Action, "%s: policy %s allows", name, p.Name)
			}
		}
	}
}
