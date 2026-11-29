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
	"fmt"
	"os"

	"github.com/peg/rampart/internal/engine"
	"github.com/spf13/cobra"
)

// lintPolicyFile prints lint findings for path and returns exit code 1 when
// any finding is an error.
func lintPolicyFile(cmd *cobra.Command, path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return fmt.Errorf("file not found: %s", path)
	}

	result := engine.LintPolicyFile(path)

	for _, f := range result.Findings {
		fmt.Fprintln(cmd.OutOrStdout(), f.String())
	}
	fmt.Fprintln(cmd.OutOrStdout(), result.Summary(path))

	if result.Warnings > 0 && result.Errors == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "")
		fmt.Fprintln(cmd.OutOrStdout(), "Warnings are informational — your policy still works.")
		fmt.Fprintln(cmd.OutOrStdout(), "Fix them to tighten your rules, or ignore if intentional.")
	}

	if result.HasErrors() {
		return exitCodeError{code: 1}
	}
	return nil
}
