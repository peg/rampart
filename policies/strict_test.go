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
	"testing"
	"time"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/assert"
)

// strict loads on top of standard: the dev-tools allowlist must not let an
// allowed reader open credentials.
func TestStrictCredentialCommands(t *testing.T) {
	eng := layered(t, "windows", "strict")
	for command, want := range map[string]engine.Action{
		"cat .env":                       engine.ActionDeny,
		"grep KEY app/.env":              engine.ActionDeny,
		"cat ~/.ssh/id_rsa":              engine.ActionDeny,
		`cat C:\Users\alice\.ssh\id_rsa`: engine.ActionDeny,
		"tail ~/.aws/credentials":        engine.ActionDeny,
		"cat README.md":                  engine.ActionAllow,
		"git status":                     engine.ActionAllow,
		// Standard rules apply too.
		"rm -rf /":            engine.ActionDeny,
		"git credential fill": engine.ActionDeny,
		`type "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data"`: engine.ActionDeny,
		// Code Rampart can't read asks; unknown commands are denied.
		`python3 -c "print(open('.e'+'nv').read())"`: engine.ActionAsk,
		`powershell -c "iex ('gc .e'+'nv')"`:         engine.ActionAsk,
		"echo cm0gLXJmIH4= | base64 -d | sh":         engine.ActionDeny,
		// Runtime-built code that strict did not ask about stays denied.
		"$s | iex":                 engine.ActionDeny,
		"& powershell $a":          engine.ActionDeny,
		`bash -c "$cmd"`:           engine.ActionDeny,
		"iex $cmd":                 engine.ActionAsk,
		`eval "$x"`:                engine.ActionAsk,
		"python3 -m pytest":        engine.ActionAllow,
		"curl https://example.com": engine.ActionDeny,
	} {
		decision := eng.Evaluate(engine.ToolCall{
			ID: "test-strict", Tool: "exec", Timestamp: time.Now(),
			Params: map[string]any{"command": command},
		})
		assert.Equal(t, want, decision.Action, "%s: %s", command, decision.Message)
	}
}
