// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/peg/rampart/internal/engine"
	"github.com/peg/rampart/internal/filetxn"
	"github.com/peg/rampart/policies"
	"gopkg.in/yaml.v3"
)

// Built-in profiles are always read from the binary. Which ones apply is
// recorded in ~/.rampart/policy-mode.yaml, a file releases before this never
// read (their strict decoder would reject new keys in config.yaml):
//
//	mode: standard   # standard (default), strict or monitor
//	packs: [guard]   # built-in profiles layered on the mode
//
// ~/.rampart/policies holds only the user's own files.

// policySelection is the content of ~/.rampart/policy-mode.yaml.
type policySelection struct {
	Mode  string   `yaml:"mode,omitempty"`
	Packs []string `yaml:"packs,omitempty"`
}

// policySelectionError names the policy-mode file that could not be read,
// so a fail-closed hook can tell the user which file to fix.
type policySelectionError struct {
	path string
	err  error
}

func (e *policySelectionError) Error() string { return e.path + ": " + e.err.Error() }
func (e *policySelectionError) Unwrap() error { return e.err }

func policySelectionPath() (string, error) {
	dir, err := rampartDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "policy-mode.yaml"), nil
}

// loadPolicySelection reads ~/.rampart/policy-mode.yaml; a missing file is the
// default (standard, no packs).
func loadPolicySelection() (policySelection, error) {
	var sel policySelection
	path, err := policySelectionPath()
	if err != nil {
		return sel, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return sel, nil
	}
	if err != nil {
		return sel, &policySelectionError{path: path, err: err}
	}
	if err := decodePolicySelection(data, &sel); err != nil {
		return sel, &policySelectionError{path: path, err: err}
	}
	return sel, nil
}

func decodePolicySelection(data []byte, sel *policySelection) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(sel)
}

// modeProfiles lists, for each mode, the built-in profiles that implement it,
// newest name first.
var modeProfiles = map[string][]string{
	"standard": {"standard"},
	"strict":   {"strict", "paranoid"},
	"monitor":  {"monitor", "yolo"},
}

// monitorSelfProtection names the standard policies that keep protecting
// Rampart itself (its binary, config, policies and token) in monitor mode,
// which otherwise only watches.
var monitorSelfProtection = []string{"block-self-modification", "block-secret-writes", "block-sensitive-writes"}

// modeForProfile maps a profile name given to `rampart init --profile` to a
// mode. Other built-in profiles are packs.
func modeForProfile(profile string) (string, bool) {
	switch profile {
	case "standard":
		return "standard", true
	case "strict", "paranoid":
		return "strict", true
	case "monitor", "yolo":
		return "monitor", true
	}
	return "", false
}

func normalizedMode(sel policySelection) string {
	if mode := strings.ToLower(strings.TrimSpace(sel.Mode)); mode != "" {
		return mode
	}
	return "standard"
}

// builtInProfileNames returns the built-in profiles sel selects: the mode's
// profile, then each pack.
func builtInProfileNames(sel policySelection) ([]string, error) {
	mode := normalizedMode(sel)
	candidates, ok := modeProfiles[mode]
	if !ok {
		return nil, fmt.Errorf("unknown mode %q in %s (want standard, strict or monitor)", sel.Mode, policySelectionDisplayPath())
	}
	var names []string
	for _, candidate := range candidates {
		if _, err := policies.Profile(candidate); err == nil {
			names = append(names, candidate)
			break
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("mode %q has no built-in profile", mode)
	}
	if mode == "strict" {
		// strict is an overlay on standard.
		names = append([]string{"standard"}, names...)
	}
	for _, pack := range sel.Packs {
		pack = strings.ToLower(strings.TrimSpace(pack))
		if to, notice := policies.Alias(pack); notice != "" && pack != "yolo" {
			if to == "standard" {
				continue // a retired pack whose rules standard now has
			}
			pack = to
		}
		if pack == "" || containsString(names, pack) {
			continue
		}
		if _, isMode := modeForProfile(pack); isMode && pack != "yolo" {
			// These repeat the standard rules; choose them with mode instead.
			return nil, fmt.Errorf("pack %q in %s is a mode; set mode instead", pack, policySelectionDisplayPath())
		}
		if _, err := policies.Profile(pack); err != nil {
			return nil, fmt.Errorf("pack %q in %s: %w", pack, policySelectionDisplayPath(), err)
		}
		names = append(names, pack)
	}
	return names, nil
}

func builtInPolicyDocs() ([]engine.EmbeddedDoc, error) {
	sel, err := loadPolicySelection()
	if err != nil {
		return nil, err
	}
	names, err := builtInProfileNames(sel)
	if err != nil {
		return nil, err
	}
	docs := make([]engine.EmbeddedDoc, 0, len(names)+1)
	for i, name := range names {
		data, err := policies.Profile(name)
		if err != nil {
			return nil, err
		}
		docs = append(docs, engine.EmbeddedDoc{Name: name, Data: data})
		if i == 0 && normalizedMode(sel) == "monitor" {
			floor, err := selfProtectionDoc(data)
			if err != nil {
				return nil, err
			}
			if floor != nil {
				docs = append(docs, engine.EmbeddedDoc{Name: "standard-self-protection", Data: floor})
			}
		}
	}
	return docs, nil
}

// selfProtectionDoc returns standard's self-protection policies that the
// monitor profile (base) does not already carry, as one policy document, or
// nil when base carries them all.
func selfProtectionDoc(base []byte) ([]byte, error) {
	standard, err := policies.Profile("standard")
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	baseNodes, err := policyNodes(base)
	if err != nil {
		return nil, err
	}
	for _, node := range baseNodes {
		have[policyNodeName(node)] = true
	}
	standardNodes, err := policyNodes(standard)
	if err != nil {
		return nil, err
	}
	var kept []*yaml.Node
	for _, want := range monitorSelfProtection {
		if have[want] {
			continue
		}
		found := false
		for _, node := range standardNodes {
			if policyNodeName(node) == want {
				kept = append(kept, node)
				found = true
			}
		}
		if !found {
			// Fail closed: monitor must never run without self-protection.
			return nil, fmt.Errorf("monitor mode: built-in standard profile has no %s policy", want)
		}
	}
	if len(kept) == 0 {
		return nil, nil
	}
	doc := map[string]any{"version": "1", "policies": kept}
	// The kept policies name standard's protected target classes.
	var root yaml.Node
	if err := yaml.Unmarshal(standard, &root); err != nil {
		return nil, err
	}
	for i := 0; len(root.Content) > 0 && i+1 < len(root.Content[0].Content); i += 2 {
		if root.Content[0].Content[i].Value == "protected_targets" {
			doc["protected_targets"] = root.Content[0].Content[i+1]
		}
	}
	return yaml.Marshal(doc)
}

// policyNodes returns the items of a policy document's policies list.
func policyNodes(data []byte) ([]*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "policies" {
			return root.Content[i+1].Content, nil
		}
	}
	return nil, nil
}

func policyNodeName(node *yaml.Node) string {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "name" {
			return node.Content[i+1].Value
		}
	}
	return ""
}

// builtInPolicyStore loads the built-in profiles policy-mode.yaml selects. It
// reads the file on every load, so a serve reload picks up a changed mode or
// pack.
func builtInPolicyStore(logger *slog.Logger) engine.PolicyStore {
	return engine.NewEmbeddedStore(builtInPolicyDocs, logger)
}

// describeBuiltInPolicy names the active built-in policy for doctor, status
// and protect, for example "built-in standard + guard (embedded)".
func describeBuiltInPolicy() string {
	desc, err := builtInPolicySummary()
	if err != nil {
		return "built-in policy unavailable (" + err.Error() + ")"
	}
	return desc
}

func builtInPolicySummary() (string, error) {
	sel, err := loadPolicySelection()
	if err != nil {
		return "", err
	}
	if _, err := builtInProfileNames(sel); err != nil {
		return "", err
	}
	parts := []string{normalizedMode(sel)}
	for _, pack := range sel.Packs {
		if pack = strings.ToLower(strings.TrimSpace(pack)); pack != "" && !containsString(parts, pack) {
			parts = append(parts, pack)
		}
	}
	return "built-in " + strings.Join(parts, " + ") + " (embedded)", nil
}

func policySelectionDisplayPath() string {
	return filepath.Join("~", ".rampart", "policy-mode.yaml")
}

// withPolicySelectionLock serializes writers of policy-mode.yaml and the
// move-aside of old copies, which can run from concurrent hooks.
func withPolicySelectionLock(fn func(path string) error) error {
	path, err := policySelectionPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return filetxn.WithLock(path, func() error { return fn(path) })
}

// recordBuiltInPolicy sets the mode (when mode is not empty) and adds packs in
// ~/.rampart/policy-mode.yaml, keeping the file's comments.
func recordBuiltInPolicy(mode string, packs ...string) error {
	return withPolicySelectionLock(func(path string) error {
		return recordBuiltInPolicyLocked(path, mode, packs...)
	})
}

func recordBuiltInPolicyLocked(path, mode string, packs ...string) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var current policySelection
	if err := decodePolicySelection(data, &current); err != nil {
		return &policySelectionError{path: path, err: err}
	}
	changed := false
	if mode != "" && current.Mode != mode {
		current.Mode = mode
		changed = true
	}
	for _, pack := range packs {
		if !containsString(current.Packs, pack) {
			current.Packs = append(current.Packs, pack)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return writePolicySelection(path, data, current)
}

// removeBuiltInPack takes pack out of ~/.rampart/policy-mode.yaml, keeping the
// file's comments. It reports whether the pack was listed.
func removeBuiltInPack(pack string) (bool, error) {
	removed := false
	err := withPolicySelectionLock(func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		var current policySelection
		if err := decodePolicySelection(data, &current); err != nil {
			return &policySelectionError{path: path, err: err}
		}
		kept := current.Packs[:0]
		for _, listed := range current.Packs {
			name := strings.ToLower(strings.TrimSpace(listed))
			if to, _ := policies.Alias(name); name == pack || to == pack {
				removed = true
				continue
			}
			kept = append(kept, listed)
		}
		if !removed {
			return nil
		}
		current.Packs = kept
		return writePolicySelection(path, data, current)
	})
	return removed, err
}

// writePolicySelection writes current over data, the file's old content.
func writePolicySelection(path string, data []byte, current policySelection) error {
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return &policySelectionError{path: path, err: err}
		}
	}
	if len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a YAML mapping", path)
	}
	if current.Mode != "" {
		if err := setYAMLMapValue(root, "mode", current.Mode); err != nil {
			return err
		}
	}
	if err := setYAMLMapValue(root, "packs", current.Packs); err != nil {
		return err
	}
	if len(root.Content) == 0 {
		return atomicWritePrivateFile(path, nil) // the default: standard, no packs
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return atomicWritePrivateFile(path, out.Bytes())
}

// setYAMLMapValue sets key to value in mapping. An empty list removes key.
func setYAMLMapValue(mapping *yaml.Node, key string, value any) error {
	list, isList := value.([]string)
	empty := isList && len(list) == 0
	var node yaml.Node
	if err := node.Encode(value); err != nil {
		return err
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			if empty {
				mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			} else {
				mapping.Content[i+1] = &node
			}
			return nil
		}
	}
	if !empty {
		mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &node)
	}
	return nil
}

// shippedProfileCopy reports which built-in profile a file in the policy
// directory is an unedited copy of: it carries Rampart's managed header with
// a content hash that still matches, under a built-in profile's file name, or
// its content (headers aside) is byte-identical to a built-in profile.
// A version-only header (releases before content hashes) proves nothing about
// edits, so such a file counts only when its content matches this binary's.
func shippedProfileCopy(name string, data []byte) (string, bool) {
	_, contentHash, content := parseManagedPolicyHeaders(data)
	if builtInProfiles[name] && contentHash != "" {
		if contentHash != fmt.Sprintf("%x", sha256.Sum256(content)) {
			return "", false // edited after Rampart wrote it
		}
		return strings.TrimSuffix(name, filepath.Ext(name)), true
	}
	for _, candidate := range policies.ProfileNames {
		if embedded, err := policies.Profile(candidate); err == nil && bytes.Equal(content, embedded) {
			return candidate, true
		}
	}
	return "", false
}

// legacyStampedCopy reports a built-in-named file with a version-only header
// that is not an unedited copy: it may be stock content from that release or
// an edit, so it is left in place and doctor asks the user to review it.
func legacyStampedCopy(name string, data []byte) (string, bool) {
	version, contentHash, _ := parseManagedPolicyHeaders(data)
	if !builtInProfiles[name] || version == "" || contentHash != "" {
		return "", false
	}
	if _, unedited := shippedProfileCopy(name, data); unedited {
		return "", false
	}
	return version, true
}

// moveAsideBuiltInCopies moves unedited copies of built-in profiles that older
// releases wrote to ~/.rampart/policies into ~/.rampart/policies/.old, after
// recording each one in policy-mode.yaml so the same built-in rules stay
// active. Edited files are left in place. With dryRun it only reports.
func moveAsideBuiltInCopies(out io.Writer, dryRun bool) error {
	return moveAsideCopies(out, dryRun, false)
}

// moveAsideCopies does the work; with builtInNamesOnly it reads only files
// named like a built-in profile.
func moveAsideCopies(out io.Writer, dryRun, builtInNamesOnly bool) error {
	dir, err := rampartDir()
	if err != nil {
		return err
	}
	policyDir := filepath.Join(dir, "policies")
	entries, err := os.ReadDir(policyDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", policyDir, err)
	}
	var candidates []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !isPolicyYAMLFile(name) || (builtInNamesOnly && !builtInProfiles[name]) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(policyDir, name))
		if err != nil {
			continue // removed meanwhile, or unreadable: the policy load reports it
		}
		if _, ok := shippedProfileCopy(name, data); ok {
			candidates = append(candidates, name)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	oldDir := filepath.Join(policyDir, ".old")
	if dryRun {
		for _, name := range candidates {
			fmt.Fprintf(out, "Would move built-in copy %s to %s\n", filepath.Join(policyDir, name), oldDir)
		}
		return nil
	}
	home := filepath.Dir(dir)
	return withPolicySelectionLock(func(selectionPath string) error {
		for _, name := range candidates {
			path := filepath.Join(policyDir, name)
			// Re-check under the lock: another process may have moved it.
			data, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			profile, ok := shippedProfileCopy(name, data)
			if !ok {
				continue
			}
			// Record first, so the same built-in rules stay active.
			switch profile {
			case "standard":
			case "paranoid", "strict":
				err = recordBuiltInPolicyLocked(selectionPath, "strict")
			case "monitor":
				err = recordBuiltInPolicyLocked(selectionPath, "", "yolo")
			default:
				// A yolo copy only ever added watch rules on top of standard, so
				// it becomes a pack rather than lowering the mode to monitor.
				err = recordBuiltInPolicyLocked(selectionPath, "", profile)
			}
			if err != nil {
				return fmt.Errorf("record %s profile: %w", profile, err)
			}
			if err := os.MkdirAll(oldDir, 0o700); err != nil {
				return err
			}
			dest := uniqueBackupPath(filepath.Join(oldDir, name))
			if err := os.Rename(path, dest); err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return fmt.Errorf("move %s aside: %w", path, err)
			}
			fmt.Fprintf(out, "Moved old built-in copy ~/%s to ~/%s (built-in profiles now load from the binary)\n", relHome(path, home), relHome(dest, home))
		}
		return nil
	})
}

// moveAsideBuiltInCopiesForHook is the hook's cheap version: only files named
// like a built-in profile are read, so a stale copy left by a binary-only
// upgrade cannot pin old rules. Failures are logged, never fatal.
func moveAsideBuiltInCopiesForHook(logger *slog.Logger) {
	var notice bytes.Buffer
	if err := moveAsideCopies(&notice, false, true); err != nil {
		logger.Debug("hook: move aside old built-in policy copies", "error", err)
	}
	if notice.Len() > 0 {
		logger.Info("hook: " + strings.TrimSpace(notice.String()))
	}
}

// uniqueBackupPath returns path, or path.1, path.2, ... whichever does not
// exist yet, so a backup never replaces an earlier one.
func uniqueBackupPath(path string) string {
	candidate := path
	for i := 1; ; i++ {
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			return candidate
		}
		candidate = fmt.Sprintf("%s.%d", path, i)
	}
}

// isBuiltInCopyPath reports whether path names a built-in profile's file in
// ~/.rampart/policies, where releases before built-ins loaded from the binary
// kept a copy.
func isBuiltInCopyPath(path string) bool {
	dir, err := rampartDir()
	if err != nil || !builtInProfiles[filepath.Base(path)] {
		return false
	}
	abs, err := filepath.Abs(path)
	return err == nil && samePath(filepath.Dir(abs), filepath.Join(dir, "policies"))
}

func isPolicyYAMLFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}
