// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// decodeUserJSON preserves arbitrary numeric fields owned by the host, both
// settings and tool arguments. The default map[string]any decoder converts
// numbers to float64, which can round values before rewriting or authorizing.
func decodeUserJSON(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func regularConfigFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing linked or non-regular configuration path %s", path)
	}
	return true, nil
}

func newSetupCodexCmd(_ *rootOptions) *cobra.Command {
	var remove bool
	var force bool

	cmd := &cobra.Command{
		Use:   "codex",
		Short: "Install Rampart lifecycle hooks for Codex",
		Long: `Installs user-level PreToolUse and PostToolUse lifecycle hooks in
~/.codex/hooks.json. The hooks protect Codex CLI, the IDE extension, and the
desktop app without replacing the codex executable.

Existing non-Rampart hooks are preserved. A legacy Rampart preload wrapper is
removed during migration to avoid evaluating shell commands twice.

Run 'rampart setup codex --remove' to uninstall.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()

			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("setup codex: resolve home: %w", err)
			}

			hooksPath := filepath.Join(codexHomeDir(home), "hooks.json")
			wrapperDir := filepath.Join(home, ".local", "bin")
			wrapperPath := filepath.Join(wrapperDir, "codex")

			if remove {
				if err := clearVerificationReceipt("codex"); err != nil {
					return fmt.Errorf("setup codex: %w", err)
				}
				removedHooks, err := removeCodexHooks(hooksPath)
				if err != nil {
					return err
				}
				removedWrapper, err := removeManagedCodexWrapper(wrapperPath)
				if err != nil {
					return err
				}
				if !removedHooks && !removedWrapper {
					fmt.Fprintln(out, "No Rampart Codex integration found. Nothing to remove.")
					return nil
				}
				if removedHooks {
					fmt.Fprintf(out, "✓ Rampart hooks removed from %s\n", hooksPath)
				}
				if removedWrapper {
					fmt.Fprintf(out, "✓ Legacy Rampart wrapper removed from %s\n", wrapperPath)
				}
				return nil
			}

			hookCommand, hookCommandWindows := currentCodexHookCommands()

			if err := installCodexHooks(hooksPath, hookCommand, hookCommandWindows, force); err != nil {
				return err
			}
			if err := recordIntegrationSetup("codex"); err != nil {
				return fmt.Errorf("setup codex: %w", err)
			}
			removedWrapper, err := removeManagedCodexWrapper(wrapperPath)
			if err != nil {
				return err
			}

			fmt.Fprintf(out, "✓ Rampart lifecycle hooks installed in %s\n", hooksPath)
			fmt.Fprintln(out, "  Covers Codex CLI, IDE extension, and desktop local tool calls.")
			fmt.Fprintln(out, "  Codex will require review of this hook definition before first use.")
			fmt.Fprintln(out, "  Next: start `codex`, type `/hooks`, and trust the Rampart hooks. Codex skips them until you do.")
			fmt.Fprintln(out, "  Then run `rampart verify codex` to confirm.")
			if codexUserHooksDisabled(home) {
				fmt.Fprintln(out, "⚠ Codex config.toml sets allow_managed_hooks_only = true, so Codex skips these hooks.")
			}
			fmt.Fprintln(out, "  Rampart approvals do not replace Codex sandbox or permission approvals.")
			fmt.Fprintln(out, "  Approval guidance: https://docs.rampart.sh/integrations/codex-cli/#decisions-and-approvals")
			if removedWrapper {
				fmt.Fprintf(out, "✓ Removed legacy preload wrapper at %s to prevent duplicate checks.\n", wrapperPath)
			}
			fmt.Fprintln(out, "  Uninstall: rampart setup codex --remove")
			printFirstRunTest(out)
			return nil
		},
	}

	cmd.Flags().BoolVar(&remove, "remove", false, "Remove Rampart Codex hooks and any managed legacy wrapper")
	cmd.Flags().BoolVar(&force, "force", false, "Replace invalid hooks.json instead of refusing")
	return cmd
}

func installCodexHooks(path, command, commandWindows string, force bool) error {
	settings := make(map[string]any)
	exists, err := regularConfigFileExists(path)
	if err != nil {
		return fmt.Errorf("setup codex: inspect %s: %w", path, err)
	}
	if exists {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("setup codex: read %s: %w", path, err)
		}
		if err := decodeUserJSON(data, &settings); err != nil {
			if !force {
				return fmt.Errorf("setup codex: existing %s has invalid JSON (use --force to replace): %w", path, err)
			}
			settings = make(map[string]any)
		}
	}

	hooks, ok := settings["hooks"].(map[string]any)
	if !ok {
		if _, exists := settings["hooks"]; exists && !force {
			return fmt.Errorf("setup codex: existing %s has a non-object hooks value (use --force to replace)", path)
		}
		hooks = make(map[string]any)
	}
	handler := map[string]any{
		"type":           "command",
		"command":        command,
		"commandWindows": commandWindows,
		"timeout":        330,
		"statusMessage":  "Rampart: checking policy (if this waits, run `rampart approve` in another terminal)",
	}
	matcher := map[string]any{
		"matcher": "*",
		"hooks":   []any{handler},
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		if existing, exists := hooks[event]; exists {
			if _, valid := existing.([]any); !valid && !force {
				return fmt.Errorf("setup codex: existing %s %s value is not an array (use --force to replace)", path, event)
			}
		}
		hooks[event] = replaceRampartMatcher(hooks[event], matcher)
	}
	settings["hooks"] = hooks
	if _, ok := settings["description"]; !ok {
		settings["description"] = "Codex lifecycle hooks, including Rampart policy enforcement."
	}
	return writeCodexHooks(path, settings)
}

func codexHooksConfiguredForHome(home string) bool {
	if codexUserHooksDisabled(home) {
		return false // Codex skips hooks.json, so Rampart's hooks never run
	}
	path := filepath.Join(codexHomeDir(home), "hooks.json")
	exists, err := regularConfigFileExists(path)
	if err != nil || !exists {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var settings map[string]any
	if decodeUserJSON(data, &settings) != nil {
		return false
	}
	command, commandWindows := currentCodexHookCommands()
	return codexHooksUseCommands(settings, command, commandWindows)
}

func currentCodexHookCommands() (string, string) {
	hookBin := resolveRampartHookBinary()
	return shellQuoteCodexHookArg(hookBin) + " hook --format codex",
		windowsQuoteCodexHookArg(hookBin) + " hook --format codex"
}

func codexHooksUseCommands(settings map[string]any, command, commandWindows string) bool {
	hooks, ok := settings["hooks"].(map[string]any)
	if !ok {
		return false
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		entries, ok := hooks[event].([]any)
		if !ok {
			return false
		}
		owned := 0
		for _, entry := range entries {
			matcher, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			handlers, _ := matcher["hooks"].([]any)
			for _, rawHandler := range handlers {
				handler, ok := rawHandler.(map[string]any)
				if !ok || !isRampartCodexHandler(handler) {
					continue
				}
				owned++
				if matcher["matcher"] != "*" || handler["type"] != "command" ||
					handler["command"] != command || handler["commandWindows"] != commandWindows ||
					!codexRampartHandlerFieldsSafe(handler) {
					return false
				}
			}
		}
		if owned != 1 {
			return false
		}
	}
	return true
}

func codexHomeDir(home string) string {
	if configured := strings.TrimSpace(os.Getenv("CODEX_HOME")); configured != "" {
		expanded := os.ExpandEnv(configured)
		if expanded == "~" {
			return filepath.Clean(home)
		}
		if len(expanded) >= 2 && expanded[0] == '~' && (expanded[1] == '/' || expanded[1] == '\\') {
			// Environment files and cross-platform launchers commonly use `/`
			// even on Windows. Accept both separator forms for a leading tilde.
			relative := strings.ReplaceAll(expanded[2:], "\\", "/")
			expanded = filepath.Join(home, filepath.FromSlash(relative))
		}
		return filepath.Clean(expanded)
	}
	return filepath.Join(home, ".codex")
}

func replaceRampartMatcher(existing any, rampartMatcher map[string]any) []any {
	kept, _ := removeRampartCodexHandlers(existing)
	return append(kept, rampartMatcher)
}

func removeCodexHooks(path string) (bool, error) {
	exists, err := regularConfigFileExists(path)
	if err != nil {
		return false, fmt.Errorf("setup codex: inspect %s: %w", path, err)
	}
	if !exists {
		return false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("setup codex: read %s: %w", path, err)
	}
	var settings map[string]any
	if err := decodeUserJSON(data, &settings); err != nil {
		return false, fmt.Errorf("setup codex: parse %s: %w", path, err)
	}
	hooks, ok := settings["hooks"].(map[string]any)
	if !ok {
		return false, nil
	}

	removed := false
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		kept, eventRemoved := removeRampartCodexHandlers(hooks[event])
		removed = removed || eventRemoved
		if !eventRemoved {
			continue
		}
		if len(kept) == 0 {
			delete(hooks, event)
		} else {
			hooks[event] = kept
		}
	}
	if !removed {
		return false, nil
	}
	settings["hooks"] = hooks
	return true, writeCodexHooks(path, settings)
}

func isRampartCodexMatcher(matcher map[string]any) bool {
	handlers, ok := matcher["hooks"].([]any)
	if !ok {
		return false
	}
	for _, rawHandler := range handlers {
		handler, ok := rawHandler.(map[string]any)
		if ok && isRampartCodexHandler(handler) {
			return true
		}
	}
	return false
}

// codexUserHooksDisabled reports whether the user's Codex config.toml sets
// the top-level allow_managed_hooks_only = true, which makes Codex skip user
// hooks, Rampart's included. Managed configuration layers can set it too and
// are not read here, so false does not prove the hooks are active.
func codexUserHooksDisabled(home string) bool {
	path := filepath.Join(codexHomeDir(home), "config.toml")
	exists, err := regularConfigFileExists(path)
	if err != nil || !exists {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			return false // top-level keys precede the first table
		}
		if hash := strings.Index(line, "#"); hash >= 0 {
			line = strings.TrimSpace(line[:hash])
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		if key == "allow_managed_hooks_only" && strings.TrimSpace(value) == "true" {
			return true
		}
	}
	return false
}

// codexRampartHandlerFieldsSafe reports whether a Rampart-owned Codex handler
// holds only the fields setup writes. Codex does not wait for an async
// handler, and fields such as "if" change when it runs, so any other field
// (including unknown future ones) means the hook may not gate tool calls.
func codexRampartHandlerFieldsSafe(handler map[string]any) bool {
	for key, value := range handler {
		switch key {
		case "type", "command", "commandWindows":
		case "statusMessage":
			if _, ok := value.(string); !ok {
				return false
			}
		case "timeout":
			var seconds float64
			ok := true
			switch number := value.(type) {
			case json.Number: // decodeUserJSON keeps numbers exact
				parsed, err := number.Float64()
				seconds, ok = parsed, err == nil
			case float64:
				seconds = number
			case int:
				seconds = float64(number)
			default:
				ok = false
			}
			if !ok || seconds <= 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isRampartCodexHandler(handler map[string]any) bool {
	for _, field := range []string{"command", "commandWindows"} {
		command, _ := handler[field].(string)
		// "hook --format codex" is Rampart's CLI contract. The executable
		// may be an absolute release path (or a Go test binary), so do not
		// key ownership detection on the basename.
		if hasRampartHookFormat(command, "codex") {
			return true
		}
	}
	return false
}

// removeRampartCodexHandlers removes only Rampart-owned commands. Codex hook
// matchers may contain multiple handlers, so setup and uninstall must preserve
// unrelated handlers and all matcher metadata.
func removeRampartCodexHandlers(existing any) ([]any, bool) {
	entries, ok := existing.([]any)
	if !ok {
		return nil, false
	}
	kept := make([]any, 0, len(entries))
	removed := false
	for _, entry := range entries {
		matcher, ok := entry.(map[string]any)
		if !ok {
			kept = append(kept, entry)
			continue
		}
		handlers, ok := matcher["hooks"].([]any)
		if !ok {
			kept = append(kept, entry)
			continue
		}
		remaining := make([]any, 0, len(handlers))
		for _, rawHandler := range handlers {
			handler, ok := rawHandler.(map[string]any)
			if ok && isRampartCodexHandler(handler) {
				removed = true
				continue
			}
			remaining = append(remaining, rawHandler)
		}
		if len(remaining) == len(handlers) {
			kept = append(kept, entry)
			continue
		}
		if len(remaining) > 0 {
			copyMatcher := make(map[string]any, len(matcher))
			for key, value := range matcher {
				copyMatcher[key] = value
			}
			copyMatcher["hooks"] = remaining
			kept = append(kept, copyMatcher)
		}
	}
	return kept, removed
}

func writeCodexHooks(path string, settings map[string]any) error {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return fmt.Errorf("setup codex: marshal hooks: %w", err)
	}
	data = append(data, '\n')
	if err := atomicWritePrivateFile(path, data); err != nil {
		return fmt.Errorf("setup codex: write hooks file: %w", err)
	}
	return nil
}

func removeManagedCodexWrapper(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("setup codex: read legacy wrapper: %w", err)
	}
	if !containsRampartPreload(string(data)) {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, fmt.Errorf("setup codex: remove legacy wrapper: %w", err)
	}
	return true, nil
}

func shellQuoteCodexHookArg(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}

func windowsQuoteCodexHookArg(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"`
}

func containsRampartPreload(content string) bool {
	return strings.Contains(content, "rampart preload") ||
		strings.Contains(content, "Rampart wrapper")
}

// codexUntrustedRampartHooks returns the Rampart hook events that have no
// trust record in Codex's config.toml. Codex keeps trust in
// [hooks.state."<hooks.json>:<event>:<group>:<handler>"] trusted_hash and
// skips a user hook without one. Whether a recorded hash still matches the
// hook is not checked; only Codex computes it.
func codexUntrustedRampartHooks(home string) ([]string, error) {
	hooksPath := filepath.Join(codexHomeDir(home), "hooks.json")
	data, err := os.ReadFile(hooksPath)
	if err != nil {
		return nil, err
	}
	var settings map[string]any
	if err := decodeUserJSON(data, &settings); err != nil {
		return nil, err
	}
	trusted := codexTrustedHookKeys(filepath.Join(codexHomeDir(home), "config.toml"))
	hooks, _ := settings["hooks"].(map[string]any)
	var untrusted []string
	for _, event := range []struct{ name, label string }{{"PreToolUse", "pre_tool_use"}, {"PostToolUse", "post_tool_use"}} {
		entries, _ := hooks[event.name].([]any)
		for group, entry := range entries {
			matcher, _ := entry.(map[string]any)
			handlers, _ := matcher["hooks"].([]any)
			for index, raw := range handlers {
				handler, _ := raw.(map[string]any)
				if handler == nil || !isRampartCodexHandler(handler) {
					continue
				}
				key := fmt.Sprintf("%s:%s:%d:%d", hooksPath, event.label, group, index)
				if !trusted[codexHookKeyFold(key)] {
					untrusted = append(untrusted, event.name)
				}
			}
		}
	}
	return untrusted, nil
}

// codexTrustedHookKeys returns the hooks.state keys in config.toml that have
// a trusted_hash.
func codexTrustedHookKeys(path string) map[string]bool {
	keys := map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		return keys
	}
	current := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			current = ""
			if rest, ok := strings.CutPrefix(line, "[hooks.state."); ok {
				if key, ok := unquoteTOMLKey(strings.TrimSuffix(rest, "]")); ok {
					current = key
				}
			}
			continue
		}
		if name, _, ok := strings.Cut(line, "="); ok && current != "" && strings.TrimSpace(name) == "trusted_hash" {
			keys[codexHookKeyFold(current)] = true
		}
	}
	return keys
}

func unquoteTOMLKey(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	switch {
	case len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'':
		return raw[1 : len(raw)-1], true
	case len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"':
		var key string
		if json.Unmarshal([]byte(raw), &key) == nil {
			return key, true
		}
	}
	return "", false
}

// codexHookKeyFold compares keys the way the file system compares paths on
// Windows and macOS: separators and letter case do not matter.
func codexHookKeyFold(key string) string {
	return strings.ToLower(strings.ReplaceAll(key, `\`, "/"))
}
