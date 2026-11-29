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

// Package policies embeds the default policy YAML profiles.
package policies

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"runtime"
)

//go:embed standard.yaml windows.yaml macos.yaml strict.yaml monitor.yaml openclaw.yaml guard.yaml
var FS embed.FS

// ProfileNames lists the available built-in policy profiles.
var ProfileNames = []string{"standard", "strict", "monitor", "openclaw", "guard"}

// aliases maps retired profile names, which users may still have in their
// config, to the profile that replaces them. Remove after one release.
var aliases = map[string]string{
	"paranoid":               "strict",
	"yolo":                   "monitor",
	"research-agent":         "standard",
	"mcp-server":             "standard",
	"block-prompt-injection": "standard",
	"production-guard":       "guard",
}

// Alias returns the profile a retired name now loads and a one-line
// deprecation notice. For any other name it returns name and "".
func Alias(name string) (string, string) {
	if to, ok := aliases[name]; ok {
		return to, fmt.Sprintf("profile %q is deprecated and will be removed in the next release; using %q", name, to)
	}
	return name, ""
}

// osRules names the file whose rules the standard profile gains on each OS.
var osRules = map[string]string{"windows": "windows.yaml", "darwin": "macos.yaml"}

// Profile returns the embedded policy YAML for a named profile. The standard
// profile includes the rules for the host OS. strict, openclaw and guard are
// overlays: they hold only what they add to standard, and the policy loader
// layers them on top of it.
func Profile(name string) ([]byte, error) {
	return ProfileFor(name, HostOS())
}

// ProfileFor returns a profile as Profile would on goos.
func ProfileFor(name, goos string) ([]byte, error) {
	name, _ = Alias(name)
	for _, p := range ProfileNames {
		if p != name {
			continue
		}
		data, err := FS.ReadFile(name + ".yaml")
		if err != nil || name != "standard" || osRules[goos] == "" {
			return data, err
		}
		extra, err := FS.ReadFile(osRules[goos])
		if err != nil {
			return nil, err
		}
		// Both files end in their policies list, so the OS rules join it.
		_, rules, ok := bytes.Cut(extra, []byte("\npolicies:\n"))
		if !ok {
			return nil, fmt.Errorf("%s has no policies list", osRules[goos])
		}
		return append(append(data, '\n'), rules...), nil
	}
	return nil, fmt.Errorf("unknown profile %q", name)
}

// HostOS is runtime.GOOS, except that WSL counts as Windows: an agent there
// can still run powershell.exe and cmd.exe.
func HostOS() string {
	if runtime.GOOS == "linux" && os.Getenv("WSL_DISTRO_NAME") != "" {
		return "windows"
	}
	return runtime.GOOS
}
