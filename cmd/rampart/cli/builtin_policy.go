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
	"time"

	"github.com/peg/rampart/internal/engine"
	"github.com/peg/rampart/policies"
	"gopkg.in/yaml.v3"
)

// Built-in profiles are always read from the binary. Which ones apply is
// recorded in ~/.rampart/config.yaml:
//
//	mode: standard   # standard (default), strict or monitor
//	packs: [guard]   # built-in profiles layered on the mode
//
// ~/.rampart/policies holds only the user's own files.

// modeProfiles lists, for each mode, the built-in profiles that implement it,
// newest name first.
var modeProfiles = map[string][]string{
	"standard": {"standard"},
	"strict":   {"strict", "paranoid"},
	"monitor":  {"monitor", "yolo"},
}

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

// builtInProfileNames returns the built-in profiles cfg selects: the mode's
// profile, then each pack.
func builtInProfileNames(cfg UserConfig) ([]string, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "standard"
	}
	candidates, ok := modeProfiles[mode]
	if !ok {
		return nil, fmt.Errorf("unknown mode %q in %s (want standard, strict or monitor)", cfg.Mode, userConfigDisplayPath())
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
	for _, pack := range cfg.Packs {
		pack = strings.ToLower(strings.TrimSpace(pack))
		if pack == "" || containsString(names, pack) {
			continue
		}
		if _, isMode := modeForProfile(pack); isMode && pack != "yolo" {
			// These repeat the standard rules; choose them with mode instead.
			return nil, fmt.Errorf("pack %q in %s is a mode; set mode instead", pack, userConfigDisplayPath())
		}
		if _, err := policies.Profile(pack); err != nil {
			return nil, fmt.Errorf("pack %q in %s: %w", pack, userConfigDisplayPath(), err)
		}
		names = append(names, pack)
	}
	return names, nil
}

func builtInPolicyDocs() ([]engine.EmbeddedDoc, error) {
	cfg, err := loadUserConfig()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", userConfigDisplayPath(), err)
	}
	names, err := builtInProfileNames(cfg)
	if err != nil {
		return nil, err
	}
	docs := make([]engine.EmbeddedDoc, 0, len(names))
	for _, name := range names {
		data, err := policies.Profile(name)
		if err != nil {
			return nil, err
		}
		docs = append(docs, engine.EmbeddedDoc{Name: name, Data: data})
	}
	return docs, nil
}

// builtInPolicyStore loads the built-in profiles config.yaml selects. It reads
// the config on every load, so a serve reload picks up a changed mode or pack.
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
	cfg, err := loadUserConfig()
	if err != nil {
		return "", fmt.Errorf("%s: %w", userConfigDisplayPath(), err)
	}
	if _, err := builtInProfileNames(cfg); err != nil {
		return "", err
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "standard"
	}
	parts := []string{mode}
	for _, pack := range cfg.Packs {
		if pack = strings.ToLower(strings.TrimSpace(pack)); pack != "" && !containsString(parts, pack) {
			parts = append(parts, pack)
		}
	}
	return "built-in " + strings.Join(parts, " + ") + " (embedded)", nil
}

func userConfigDisplayPath() string {
	return filepath.Join("~", ".rampart", "config.yaml")
}

// recordBuiltInPolicy sets the mode (when mode is not empty) and adds packs in
// ~/.rampart/config.yaml, keeping the file's other keys and comments.
func recordBuiltInPolicy(mode string, packs ...string) error {
	path, err := userConfigPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var current UserConfig
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&current); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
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

	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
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
	if len(current.Packs) > 0 {
		if err := setYAMLMapValue(root, "packs", current.Packs); err != nil {
			return err
		}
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

func setYAMLMapValue(mapping *yaml.Node, key string, value any) error {
	var node yaml.Node
	if err := node.Encode(value); err != nil {
		return err
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = &node
			return nil
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &node)
	return nil
}

// shippedProfileCopy reports which built-in profile a file in the policy
// directory is an unedited copy of. A copy carries Rampart's managed header
// (with a content hash that still matches, when it has one) under a built-in
// profile's file name, or is byte-identical to a built-in profile.
func shippedProfileCopy(name string, data []byte) (string, bool) {
	profile := strings.TrimSuffix(name, filepath.Ext(name))
	version, contentHash, content := parseManagedPolicyHeaders(data)
	if builtInProfiles[name] && (version != "" || contentHash != "") {
		if contentHash != "" && contentHash != fmt.Sprintf("%x", sha256.Sum256(content)) {
			return "", false // edited after Rampart wrote it
		}
		return profile, true
	}
	for _, candidate := range policies.ProfileNames {
		if embedded, err := policies.Profile(candidate); err == nil && bytes.Equal(content, embedded) {
			return candidate, true
		}
	}
	return "", false
}

// moveAsideBuiltInCopies moves unedited copies of built-in profiles that older
// releases wrote to ~/.rampart/policies into ~/.rampart/policies/.old, after
// recording each one in config.yaml so the same built-in rules stay active.
// Edited files are left in place. With dryRun it only reports.
func moveAsideBuiltInCopies(out io.Writer, dryRun bool) error {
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
	oldDir := filepath.Join(policyDir, ".old")
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !isPolicyYAMLFile(name) {
			continue
		}
		path := filepath.Join(policyDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		profile, ok := shippedProfileCopy(name, data)
		if !ok {
			continue
		}
		if dryRun {
			fmt.Fprintf(out, "Would move built-in copy %s to %s\n", path, oldDir)
			continue
		}
		// Record first: until the file moves, the copy and the built-in
		// share policy names and the copy wins, so nothing is lost either way.
		switch profile {
		case "standard":
		case "paranoid":
			err = recordBuiltInPolicy("strict")
		default:
			// A yolo copy only ever added watch rules on top of standard, so
			// it becomes a pack rather than lowering the mode to monitor.
			err = recordBuiltInPolicy("", profile)
		}
		if err != nil {
			return fmt.Errorf("record %s profile in %s: %w", profile, userConfigDisplayPath(), err)
		}
		if err := os.MkdirAll(oldDir, 0o700); err != nil {
			return err
		}
		dest := filepath.Join(oldDir, name)
		if _, err := os.Lstat(dest); err == nil {
			dest += "." + time.Now().UTC().Format("20060102T150405Z")
		}
		if err := os.Rename(path, dest); err != nil {
			return fmt.Errorf("move %s aside: %w", path, err)
		}
		home := filepath.Dir(dir)
		fmt.Fprintf(out, "Moved old built-in copy ~/%s to ~/%s (built-in profiles now load from the binary)\n", relHome(path, home), relHome(dest, home))
	}
	return nil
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
