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

	"github.com/spf13/cobra"
)

// newPreloadCmd keeps the removed "rampart preload" command line resolvable:
// old "setup codex" releases wrote a ~/.local/bin/codex wrapper that runs
// "rampart preload -- codex". It fails closed and points at the native hooks.
func newPreloadCmd(_ *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:                "preload",
		Hidden:             true,
		DisableFlagParsing: true,
		SilenceUsage:       true,
		RunE: func(_ *cobra.Command, _ []string) error {
			return fmt.Errorf("rampart preload was removed; run 'rampart setup codex' (it replaces the old codex wrapper) or 'rampart protect'")
		},
	}
}
