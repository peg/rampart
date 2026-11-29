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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenShow_PrintsPersistedToken(t *testing.T) {
	testSetHome(t, t.TempDir())
	const want = "rampart_test_token_123"
	require.NoError(t, persistToken(want))

	// Bare "rampart token" now shows help, not the admin token.
	// Use "rampart token show" to get the admin token.
	stdout, _, err := runCLI(t, "token", "show")
	require.NoError(t, err)
	assert.Equal(t, want, stdout)
}

func TestTokenRotateForce_GeneratesAndPersistsToken(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd := NewRootCmd(context.Background(), stdout, stderr)
	cmd.SetArgs([]string{"token", "rotate", "--force"})

	require.NoError(t, cmd.Execute())

	got := stdout.String()
	assert.Regexp(t, regexp.MustCompile(`^[a-f0-9]{64}\n$`), got)

	data, err := os.ReadFile(filepath.Join(home, ".rampart", "token"))
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(got), string(data))
}

func TestTokenRotateConfirmNo_DoesNotOverwrite(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	require.NoError(t, persistToken("existing-token"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd := NewRootCmd(context.Background(), stdout, stderr)
	cmd.SetArgs([]string{"token", "rotate"})
	cmd.SetIn(bytes.NewBufferString("n\n"))

	require.NoError(t, cmd.Execute())

	assert.Equal(t, "Rotate token and overwrite ~/.rampart/token? [y/N]: ", stdout.String())
	tok, err := readPersistedToken()
	require.NoError(t, err)
	assert.Equal(t, "existing-token", tok)
}

func TestTokenRotateConfirmYes_Overwrites(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	require.NoError(t, persistToken("old-token"))

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd := NewRootCmd(context.Background(), stdout, stderr)
	cmd.SetArgs([]string{"token", "rotate"})
	cmd.SetIn(bytes.NewBufferString("yes\n"))

	require.NoError(t, cmd.Execute())

	got := stdout.String()
	assert.Regexp(t, regexp.MustCompile(`^Rotate token and overwrite ~/.rampart/token\? \[y/N\]: [a-f0-9]{64}\n$`), got)
	tok, err := readPersistedToken()
	require.NoError(t, err)
	assert.Regexp(t, regexp.MustCompile(`^[a-f0-9]{64}$`), tok)
	assert.NotEqual(t, "old-token", tok)
}

func TestParseDuration(t *testing.T) {
	tests := []struct {
		input string
		want  time.Duration
		err   bool
	}{
		{"24h", 24 * time.Hour, false},
		{"1h", time.Hour, false},
		{"7d", 7 * 24 * time.Hour, false},
		{"30d", 30 * 24 * time.Hour, false},
		{"1d", 24 * time.Hour, false},
		{"invalid", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := parseDuration(tt.input)
			if (err != nil) != tt.err {
				t.Fatalf("parseDuration(%q) err=%v, wantErr=%v", tt.input, err, tt.err)
			}
			if !tt.err && got != tt.want {
				t.Errorf("parseDuration(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}
