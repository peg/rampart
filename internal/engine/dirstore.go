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

package engine

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxPolicyFileSize is the maximum size of a policy YAML file we will parse.
// This prevents billion-laughs / anchor-expansion DoS where a small YAML input
// expands to an arbitrarily large in-memory structure.
// 1MB is orders of magnitude larger than any reasonable policy file.
const maxPolicyFileSize = 1 << 20 // 1 MiB

// safeUnmarshal wraps strict YAML decoding with three protections:
//  1. Input size cap — rejects data larger than maxPolicyFileSize.
//  2. Panic recovery — catches panics from malformed/adversarial YAML and
//     returns them as errors instead of crashing the process.
//  3. Known-field validation — rejects misspelled policy fields instead of
//     silently broadening a rule when an unknown condition decodes as empty.
func safeUnmarshal(data []byte, v any) (retErr error) {
	if len(data) > maxPolicyFileSize {
		return fmt.Errorf("policy file too large (%d bytes, max %d)", len(data), maxPolicyFileSize)
	}
	defer func() {
		if r := recover(); r != nil {
			retErr = fmt.Errorf("yaml parse panic: %v", r)
		}
	}()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return fmt.Errorf("policy must contain exactly one YAML document")
	} else if err != io.EOF {
		return err
	}
	return nil
}

// PolicyStore is the interface for loading policy configurations.
// Implemented by FileStore, MemoryStore, MultiStore, MixedStore, and LayeredStore.
type PolicyStore interface {
	Load() (*Config, error)
	Path() string
}

// MultiStore combines a primary config file with additional files from a directory.
type MultiStore struct {
	file   string // primary config file (may be empty)
	dir    string // directory of additional configs (may be empty)
	logger *slog.Logger
}

// NewMultiStore creates a store that loads from a file and/or directory.
// Either file or dir may be empty.
func NewMultiStore(file, dir string, logger *slog.Logger) *MultiStore {
	if logger == nil {
		logger = slog.Default()
	}
	return &MultiStore{file: file, dir: dir, logger: logger}
}

// Load reads the primary file (if set) and all directory files, merging them.
func (s *MultiStore) Load() (*Config, error) {
	var primary *Config
	if s.file != "" {
		absFile, err := filepath.Abs(s.file)
		if err != nil {
			return nil, fmt.Errorf("engine: resolve file %q: %w", s.file, err)
		}
		primary, err = NewFileStore(absFile).Load()
		if err != nil {
			return nil, err
		}
	}

	var dirFiles []string
	if s.dir != "" {
		absDir, err := filepath.Abs(s.dir)
		if err != nil {
			return nil, fmt.Errorf("engine: resolve dir %q: %w", s.dir, err)
		}

		entries, err := os.ReadDir(absDir)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("engine: read dir %q: %w", absDir, err)
		}
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := e.Name()
				if filepath.Ext(name) == ".yaml" || filepath.Ext(name) == ".yml" {
					full := filepath.Join(absDir, name)
					// Skip if same as primary file.
					if s.file != "" {
						absFile, _ := filepath.Abs(s.file)
						if full == absFile {
							continue
						}
					}
					dirFiles = append(dirFiles, full)
				}
			}
			sort.Strings(dirFiles)
		} else {
			s.logger.Debug("engine: config dir does not exist, skipping", "dir", absDir)
		}
	}

	if primary == nil && len(dirFiles) == 0 {
		return nil, fmt.Errorf("engine: no config file or directory specified")
	}
	if len(dirFiles) == 0 {
		return primary, nil
	}

	directory, err := mergeYAMLFiles(dirFiles, s.logger)
	if err != nil {
		return nil, err
	}
	if primary == nil {
		applyStrictestDefault(directory, directory.unmatchedDefault)
		return directory, nil
	}
	strictest := stricterDefault(unmatchedDefault(primary), directory.unmatchedDefault)

	// MultiStore is an explicit layering construct: the primary file wins on
	// name collisions, matching Rampart's historical behavior. Directory files
	// are still merged and validated together first, so duplicates within the
	// policy directory remain hard errors instead of becoming order-dependent.
	seen := make(map[string]struct{}, len(primary.Policies))
	for _, policy := range primary.Policies {
		seen[policy.Name] = struct{}{}
	}
	for _, policy := range directory.Policies {
		if _, duplicate := seen[policy.Name]; duplicate {
			s.logger.Debug("engine: primary policy overrides directory policy", "name", policy.Name, "primary", s.file, "directory", policy.FilePath)
			continue
		}
		seen[policy.Name] = struct{}{}
		primary.Policies = append(primary.Policies, policy)
	}
	if primary.DefaultAction == "" {
		primary.DefaultAction = directory.DefaultAction
	}
	applyStrictestDefault(primary, strictest)
	if primary.Notify == nil {
		primary.Notify = directory.Notify
	}
	if primary.responseRegexCache == nil {
		primary.responseRegexCache = make(map[string]*regexp.Regexp)
	}
	for pattern, compiled := range directory.responseRegexCache {
		primary.responseRegexCache[pattern] = compiled
	}
	return primary, nil
}

// Path returns a description of the sources.
func (s *MultiStore) Path() string {
	if s.file != "" && s.dir != "" {
		return fmt.Sprintf("%s + %s/", s.file, s.dir)
	}
	if s.file != "" {
		return s.file
	}
	return s.dir + "/"
}

// MixedStore combines a primary PolicyStore (e.g. the built-in policy) with
// additional YAML files from a directory. The primary wins on name
// collisions. Useful when the primary config is not file-based.
type MixedStore struct {
	primary PolicyStore
	dir     string
	logger  *slog.Logger
}

// NewMixedStore creates a store that merges a primary PolicyStore with a directory.
func NewMixedStore(primary PolicyStore, dir string, logger *slog.Logger) *MixedStore {
	if logger == nil {
		logger = slog.Default()
	}
	return &MixedStore{primary: primary, dir: dir, logger: logger}
}

// Load reads the primary store and all directory files, merging them.
func (s *MixedStore) Load() (*Config, error) {
	// Load primary store first.
	merged, err := s.primary.Load()
	if err != nil {
		return nil, fmt.Errorf("engine: load primary store: %w", err)
	}

	// Load directory files.
	if s.dir == "" {
		return merged, nil
	}

	absDir, err := filepath.Abs(s.dir)
	if err != nil {
		return nil, fmt.Errorf("engine: resolve dir %q: %w", s.dir, err)
	}

	entries, err := os.ReadDir(absDir)
	if err != nil {
		if os.IsNotExist(err) {
			s.logger.Debug("engine: config dir does not exist, skipping", "dir", absDir)
			return merged, nil
		}
		return nil, fmt.Errorf("engine: read dir %q: %w", absDir, err)
	}

	var dirFiles []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if filepath.Ext(name) == ".yaml" || filepath.Ext(name) == ".yml" {
			dirFiles = append(dirFiles, filepath.Join(absDir, name))
		}
	}
	sort.Strings(dirFiles)

	if len(dirFiles) == 0 {
		return merged, nil
	}

	// Merge directory configs into merged.
	seen := make(map[string]bool)
	for _, p := range merged.Policies {
		seen[p.Name] = true
	}

	dirCfg, err := mergeYAMLFiles(dirFiles, s.logger)
	if err != nil {
		return nil, fmt.Errorf("engine: load config dir %q: %w", absDir, err)
	}

	strictest := stricterDefault(unmatchedDefault(merged), dirCfg.unmatchedDefault)
	if merged.DefaultAction == "" && dirCfg.DefaultAction != "" {
		merged.DefaultAction = dirCfg.DefaultAction
	}
	if merged.Notify == nil && dirCfg.Notify != nil {
		merged.Notify = dirCfg.Notify
	}
	mergeProtectedTargets(merged, dirCfg.ProtectedTargets)
	// The primary store is the floor (the built-in policy): a directory file
	// can add policies but never replace one, so a policy that reuses a
	// built-in name is ignored.
	for _, p := range dirCfg.Policies {
		if seen[p.Name] {
			s.logger.Warn("engine: ignored policy that reuses a built-in policy name", "name", p.Name, "file", p.FilePath)
			continue
		}
		seen[p.Name] = true
		merged.Policies = append(merged.Policies, p)
	}
	if merged.responseRegexCache == nil {
		merged.responseRegexCache = make(map[string]*regexp.Regexp)
	}
	for k, v := range dirCfg.responseRegexCache {
		merged.responseRegexCache[k] = v
	}
	applyStrictestDefault(merged, strictest)

	return merged, nil
}

// EmbeddedDoc is a named in-memory policy document, such as a built-in
// profile. Its policies record "embedded:<Name>" as their source.
type EmbeddedDoc struct {
	Name string
	Data []byte
}

// EmbeddedStore merges in-memory policy documents the way a policy directory
// is merged. The docs function runs on every Load, so a change to which
// documents are active applies on the next reload.
type EmbeddedStore struct {
	docs   func() ([]EmbeddedDoc, error)
	logger *slog.Logger
}

// NewEmbeddedStore creates a store over the documents docs returns.
func NewEmbeddedStore(docs func() ([]EmbeddedDoc, error), logger *slog.Logger) *EmbeddedStore {
	if logger == nil {
		logger = slog.Default()
	}
	return &EmbeddedStore{docs: docs, logger: logger}
}

// Load merges the current documents.
func (s *EmbeddedStore) Load() (*Config, error) {
	docs, err := s.docs()
	if err != nil {
		return nil, err
	}
	sources := make([]policyDoc, 0, len(docs))
	for _, doc := range docs {
		sources = append(sources, policyDoc{path: "embedded:" + doc.Name, data: doc.Data})
	}
	merged, err := mergePolicyDocs(sources, s.logger)
	if err != nil {
		return nil, err
	}
	applyStrictestDefault(merged, merged.unmatchedDefault)
	return merged, nil
}

// Path names the documents, for example "embedded:standard+guard".
func (s *EmbeddedStore) Path() string {
	docs, err := s.docs()
	if err != nil {
		return "embedded"
	}
	names := make([]string, 0, len(docs))
	for _, doc := range docs {
		names = append(names, doc.Name)
	}
	return "embedded:" + strings.Join(names, "+")
}

// catchAllPolicy is the standard profile's lowest-priority allow-everything
// policy. It stands in for default_action: allow, so the file that carries it
// allows unmatched calls whatever its default_action says.
const catchAllPolicy = "allow-unmatched"

// unmatchedDefault is what one policy file does with a call none of its rules
// match: allow if it carries the catch-all, otherwise its default_action
// ("" when the file leaves the default to others).
func unmatchedDefault(cfg *Config) string {
	for _, p := range cfg.Policies {
		if p.Name == catchAllPolicy {
			return "allow"
		}
	}
	return cfg.DefaultAction
}

func defaultRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "":
		return -1
	case "allow":
		return 0
	case "watch", "log":
		return 1
	case "ask", "require_approval":
		return 2
	default: // deny, and anything invalid fails closed
		return 3
	}
}

func stricterDefault(a, b string) string {
	if defaultRank(b) > defaultRank(a) {
		return b
	}
	return a
}

// applyStrictestDefault makes the strictest unmatched default among the
// loaded files win. The catch-all is an allow rule, and a rule always beats
// the default, so left in place it would turn another file's default_action
// deny or ask (paranoid, openclaw) into allow. When a stricter default is
// loaded the catch-all is dropped and that default applies.
func applyStrictestDefault(merged *Config, strictest string) {
	if defaultRank(strictest) <= defaultRank("allow") {
		return
	}
	kept := merged.Policies[:0]
	for _, p := range merged.Policies {
		if p.Name != catchAllPolicy {
			kept = append(kept, p)
		}
	}
	merged.Policies = kept
	merged.DefaultAction = strictest
}

// Path returns a description of this store's sources.
func (s *MixedStore) Path() string {
	return s.primary.Path() + " + " + s.dir + "/"
}

// mergeYAMLFiles reads and merges multiple YAML policy files into one Config.
// The first file that specifies default_action wins. Present invalid files fail
// the load so malformed restrictions are never silently omitted.
func mergeYAMLFiles(files []string, logger *slog.Logger) (*Config, error) {
	docs := make([]policyDoc, 0, len(files))
	for _, f := range files {
		// Check file size before reading to avoid loading huge files into memory.
		if info, statErr := os.Stat(f); statErr == nil && info.Size() > maxPolicyFileSize {
			return nil, fmt.Errorf("engine: policy %q is too large (%d bytes, max %d)", f, info.Size(), maxPolicyFileSize)
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("engine: read policy %q: %w", f, err)
		}
		docs = append(docs, policyDoc{path: f, data: data})
	}
	return mergePolicyDocs(docs, logger)
}

type policyDoc struct {
	path string
	data []byte
}

// mergePolicyDocs merges parsed policy documents in order; see mergeYAMLFiles.
func mergePolicyDocs(docs []policyDoc, logger *slog.Logger) (*Config, error) {
	merged := &Config{
		Version:            "1",
		responseRegexCache: make(map[string]*regexp.Regexp),
	}
	seen := make(map[string]string) // policy name -> first source path
	var loadedFiles []string

	for _, doc := range docs {
		f, data := doc.path, doc.data
		var cfg Config
		if err := safeUnmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("engine: parse policy %q: %w", f, err)
		}
		if err := cfg.validate(); err != nil {
			return nil, fmt.Errorf("engine: invalid policy file %q: %w", f, err)
		}

		// Take default_action from first file that specifies one.
		if merged.DefaultAction == "" && cfg.DefaultAction != "" {
			merged.DefaultAction = cfg.DefaultAction
		}
		mergeProtectedTargets(merged, cfg.ProtectedTargets)
		merged.unmatchedDefault = stricterDefault(merged.unmatchedDefault, unmatchedDefault(&cfg))

		// Take notify from first file that specifies one.
		if merged.Notify == nil && cfg.Notify != nil {
			merged.Notify = cfg.Notify
		}

		// Merge policies. Unexpected duplicate names fail closed; the one
		// explicitly recognized legacy managed-profile collision is retired by
		// the next OpenClaw policy refresh.
		for _, p := range cfg.Policies {
			if p.Name == "" {
				return nil, fmt.Errorf("engine: policy in %q has no name", f)
			}
			if firstPath, duplicate := seen[p.Name]; duplicate {
				if isLegacyManagedProfileCollision(p.Name, firstPath, f) {
					// Rampart <=1.5 shipped block-self-modification in both the
					// OpenClaw and standard managed profiles. Directory ordering
					// historically made the OpenClaw rule authoritative. Preserve
					// exactly that narrow upgrade path while continuing to fail
					// closed on every other duplicate.
					logger.Warn("engine: skipped legacy managed profile duplicate", "name", p.Name, "first", firstPath, "duplicate", f)
					continue
				}
				return nil, fmt.Errorf("engine: duplicate policy name %q in %q", p.Name, f)
			}
			p.FilePath = f
			seen[p.Name] = f
			merged.Policies = append(merged.Policies, p)
		}
		for pattern, compiled := range cfg.responseRegexCache {
			merged.responseRegexCache[pattern] = compiled
		}

		loadedFiles = append(loadedFiles, f)
	}

	if len(loadedFiles) == 0 {
		return nil, fmt.Errorf("engine: no valid policy files found")
	}

	logger.Info("engine: loaded policy files", "files", loadedFiles, "policies", len(merged.Policies))
	return merged, nil
}

func isLegacyManagedProfileCollision(name, firstPath, duplicatePath string) bool {
	if name != "block-self-modification" {
		return false
	}
	first := filepath.Base(firstPath)
	duplicate := filepath.Base(duplicatePath)
	return (first == "openclaw.yaml" && duplicate == "standard.yaml") ||
		(first == "standard.yaml" && duplicate == "openclaw.yaml")
}

// LayeredStore wraps a base PolicyStore and layers an optional extra policy file on top.
// The base store's DefaultAction and Notify take precedence. Deny wins across both layers.
// An empty extra path disables layering. Once a path is configured, every load
// failure is an error so repository restrictions cannot disappear through
// malformed input or a file-removal race.
type LayeredStore struct {
	base   PolicyStore
	extra  string // path to extra policy file; empty = disabled
	logger *slog.Logger
}

// NewLayeredStore creates a LayeredStore. If extraPath is empty, it behaves identically to base.
func NewLayeredStore(base PolicyStore, extraPath string, logger *slog.Logger) *LayeredStore {
	if logger == nil {
		logger = slog.Default()
	}
	return &LayeredStore{base: base, extra: extraPath, logger: logger}
}

// Load loads the base config and merges the extra project policy on top. An
// empty project path is optional, but a configured path must remain readable
// and valid so enforcement callers fail closed.
func (s *LayeredStore) Load() (*Config, error) {
	cfg, err := s.base.Load()
	if err != nil {
		return nil, err
	}
	if s.extra == "" {
		return cfg, nil
	}
	info, err := os.Stat(s.extra)
	if err != nil {
		return nil, fmt.Errorf("engine: inspect project policy %q: %w", s.extra, err)
	}
	if !info.Mode().IsRegular() {
		// A link to a device or pipe would never finish reading.
		return nil, fmt.Errorf("engine: read project policy %q: not a regular file", s.extra)
	}
	if info.Size() > maxPolicyFileSize {
		return nil, fmt.Errorf("engine: project policy %q is too large (%d bytes, max %d)", s.extra, info.Size(), maxPolicyFileSize)
	}
	data, err := os.ReadFile(s.extra)
	if err != nil {
		return nil, fmt.Errorf("engine: read project policy %q: %w", s.extra, err)
	}
	var extraCfg Config
	if err := safeUnmarshal(data, &extraCfg); err != nil {
		return nil, fmt.Errorf("engine: parse project policy %q: %w", s.extra, err)
	}
	if err := extraCfg.validate(); err != nil {
		return nil, fmt.Errorf("engine: validate project policy %q: %w", s.extra, err)
	}
	return mergeProjectPolicy(cfg, &extraCfg, s.extra, s.logger), nil
}

// Path returns a combined description of both sources.
func (s *LayeredStore) Path() string {
	if s.extra == "" {
		return s.base.Path()
	}
	return s.base.Path() + " + " + s.extra
}

// mergeProjectPolicy merges project policies into the base config.
// Base wins for DefaultAction and Notify. Duplicate policy names are skipped with a warning.
// The result keeps the global layers' config, so the engine can hold every
// decision to at least what they decide alone.
func mergeProjectPolicy(base, project *Config, projectPath string, logger *slog.Logger) *Config {
	result := *base
	result.global = base
	if base.global != nil {
		result.global = base.global
	}
	result.Policies = make([]Policy, len(base.Policies))
	for i, p := range base.Policies {
		// Own rule slices: protected targets resolve separately for each config.
		p.Rules = append([]Rule(nil), p.Rules...)
		result.Policies[i] = p
	}

	seen := make(map[string]bool, len(base.Policies))
	for _, p := range base.Policies {
		seen[p.Name] = true
	}
	for _, p := range project.Policies {
		if seen[p.Name] {
			logger.Warn("project policy: duplicate policy name skipped", "name", p.Name, "project", projectPath)
			continue
		}
		seen[p.Name] = true
		// Mark policy as coming from project policy file.
		p.Source = "project"
		if p.FilePath == "" {
			p.FilePath = projectPath
		}
		result.Policies = append(result.Policies, p)
	}
	mergeProtectedTargets(&result, project.ProtectedTargets)
	// Deep-copy responseRegexCache to avoid aliasing base's map.
	newCache := make(map[string]*regexp.Regexp, len(base.responseRegexCache)+len(project.responseRegexCache))
	for k, v := range base.responseRegexCache {
		newCache[k] = v
	}
	for k, v := range project.responseRegexCache {
		newCache[k] = v
	}
	result.responseRegexCache = newCache
	return &result
}
