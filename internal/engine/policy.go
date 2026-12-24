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
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/peg/rampart/internal/notify"
	"gopkg.in/yaml.v3"
)

// Config is the top-level policy configuration loaded from YAML.
type Config struct {
	// Version is the policy schema version. Currently "1".
	Version string `yaml:"version"`

	// DefaultAction determines what happens when no rule matches a tool call.
	// Valid values: "allow", "deny", "ask", "watch", or the deprecated
	// "log" alias. Default: "deny".
	DefaultAction string `yaml:"default_action"`

	// Policies is the ordered list of policy rules.
	Policies []Policy `yaml:"policies"`

	// ProtectedTargets names classes of paths (for example secret, self and
	// system) that rules refer to with protected_target. Files that are loaded
	// together share one list: a class named in several files has every
	// group from each of them.
	ProtectedTargets map[string][]TargetGroup `yaml:"protected_targets,omitempty"`

	// Notify configures webhook notifications for policy decisions.
	Notify *NotifyConfig `yaml:"notify,omitempty"`

	// Tests contains optional inline policy test cases. Tests are metadata for
	// policy tooling and are not consulted during enforcement.
	Tests []TestCase `yaml:"tests,omitempty"`

	responseRegexCache map[string]*regexp.Regexp

	// unmatchedDefault is the strictest unmatched default among the files a
	// directory merge read; see applyStrictestDefault.
	unmatchedDefault string

	// global is the configuration without project policies, set when a
	// project policy is layered on top. The engine never decides more loosely
	// than global does.
	global *Config
}

const maxResponseRegexPatternLength = 500

var responseRegexBackreferencePattern = regexp.MustCompile(`\\[1-9][0-9]*`)

// Policy is a named set of rules scoped to specific agents and tools.
type Policy struct {
	// Name uniquely identifies this policy.
	Name string `yaml:"name"`

	// Description documents the policy's purpose for operators. It does not
	// affect matching or enforcement.
	Description string `yaml:"description,omitempty"`

	// Priority controls evaluation order. Lower number = higher priority.
	// Default: 100. When multiple policies match, deny always wins
	// regardless of priority.
	Priority int `yaml:"priority,omitempty"`

	// Enabled allows disabling a policy without removing it.
	// Default: true.
	Enabled *bool `yaml:"enabled,omitempty"`

	// AllowOverride lets a permanent allow rule the user adds for one exact
	// command lift this policy's denies. Other denies always win.
	AllowOverride bool `yaml:"allow_override,omitempty"`

	// Match defines which tool calls this policy applies to.
	Match Match `yaml:"match"`

	// Rules are evaluated top-to-bottom. First matching rule wins
	// within this policy.
	Rules []Rule `yaml:"rules"`

	// Source indicates where this policy was loaded from.
	// "project" for .rampart/policy.yaml, empty for global policies.
	// This is set at runtime during mergeProjectPolicy, not in YAML.
	Source string `yaml:"-"`

	// FilePath is the absolute path of the YAML file this policy was loaded from.
	// Set at runtime during store loading. Used for --once rule consumption
	// and expired rule cleanup.
	FilePath string `yaml:"-"`
}

// IsEnabled returns whether this policy is active.
// Defaults to true if not explicitly set.
func (p Policy) IsEnabled() bool {
	if p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// EffectivePriority returns the policy's priority, defaulting to 100.
func (p Policy) EffectivePriority() int {
	if p.Priority == 0 {
		return 100
	}
	return p.Priority
}

// Match defines the scope of a policy: which agents and tools it applies to.
type Match struct {
	// Agent is a glob pattern for agent identity.
	// "*" matches all agents. "ops-*" matches "ops-deploy", "ops-monitor".
	// Default: "*".
	Agent string `yaml:"agent,omitempty"`

	// Session is a glob pattern for session identity (e.g. "myrepo/main").
	// "*" matches all sessions. "" defaults to "*".
	Session string `yaml:"session,omitempty"`

	// Tool is a glob pattern or list of tool names.
	// "exec" matches only exec. "fs.*" matches "fs.read", "fs.write".
	// Can be a string or list of strings in YAML.
	Tool StringOrSlice `yaml:"tool"`
}

// EffectiveAgent returns the agent pattern, defaulting to "*".
func (m Match) EffectiveAgent() string {
	if m.Agent == "" {
		return "*"
	}
	return m.Agent
}

// EffectiveSession returns the session pattern, defaulting to "*".
func (m Match) EffectiveSession() string {
	if m.Session == "" {
		return "*"
	}
	return m.Session
}

// Rule is a single policy rule.
type Rule struct {
	// Action is what to do when this rule matches: "allow", "deny", "watch",
	// or "ask". "log" is a deprecated alias for "watch".
	Action string `yaml:"action"`

	// Ask configures action: ask behavior.
	// - audit: when true, mirror ask prompts to rampart serve (best-effort).
	Ask AskActionConfig `yaml:"ask,omitempty" json:"ask,omitempty"`

	// When defines the conditions under which this rule matches.
	When Condition `yaml:"when"`

	// Message is a human-readable reason shown to the agent on denial
	// and recorded in the audit trail.
	Message string `yaml:"message"`

	// Added records when a user-managed rule was created. It is metadata written
	// by `rampart allow` and `rampart block` and does not affect enforcement.
	Added time.Time `yaml:"added,omitempty"`

	// Webhook belonged to the removed webhook action. It is still decoded so
	// that policies setting it fail validation with errWebhookRemoved rather
	// than a generic unknown-field error.
	Webhook any `yaml:"webhook,omitempty" json:"-"`

	// ExpiresAt is an optional UTC timestamp after which this rule is ignored.
	// Used by `rampart allow --for <duration>` to create time-scoped exceptions.
	ExpiresAt *time.Time `yaml:"expires_at,omitempty"`

	// Once marks this rule as single-use. After it matches and allows a call,
	// it should be removed from the policy file.
	Once bool `yaml:"once,omitempty"`
}

// IsExpired returns true if the rule has an expiry time that has passed.
func (r Rule) IsExpired() bool {
	return r.ExpiresAt != nil && time.Now().UTC().After(*r.ExpiresAt)
}

// AskActionConfig defines optional behavior for action: ask rules.
type AskActionConfig struct {
	Audit        bool `yaml:"audit" json:"audit"`
	HeadlessOnly bool `yaml:"headless_only" json:"headless_only"`
}

// errWebhookRemoved is returned for policies that still use the removed
// webhook action.
var errWebhookRemoved = errors.New(`action "webhook" was removed after v1.11.1; use "ask" or "deny" instead`)

// ParseAction converts the rule's action string to an Action constant.
// Returns an error for unknown actions.
func (r Rule) ParseAction() (Action, error) {
	switch strings.ToLower(r.Action) {
	case "allow":
		return ActionAllow, nil
	case "deny":
		return ActionDeny, nil
	case "watch", "log": // "log" kept as deprecated alias
		return ActionWatch, nil
	case "require_approval":
		return 0, fmt.Errorf("action \"require_approval\" was removed in v0.9.9; use \"ask\" instead (see migration guide)")
	case "webhook":
		return 0, errWebhookRemoved
	case "ask":
		return ActionAsk, nil
	default:
		return ActionAllow, fmt.Errorf("engine: unknown action %q", r.Action)
	}
}

// AskAuditEnabled reports whether this rule should be treated as ask+audit.
func (r Rule) AskAuditEnabled() bool {
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action == "ask" {
		return r.Ask.Audit
	}
	return false
}

// HeadlessOnlyEnabled reports whether action: ask should bypass native prompts
// and require serve-backed blocking approval flow.
func (r Rule) HeadlessOnlyEnabled() bool {
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action == "ask" {
		return r.Ask.HeadlessOnly
	}
	return false
}

// Condition defines when a rule matches. All specified fields must match
// (AND logic). Within a field, any pattern matching is sufficient (OR logic).
type Condition struct {
	// CommandMatches is a list of glob patterns for exec commands.
	// Any matching pattern triggers the rule.
	CommandMatches []string `yaml:"command_matches,omitempty"`

	// CommandNotMatches excludes commands from matching.
	// If a command matches any of these, the rule does not apply.
	CommandNotMatches []string `yaml:"command_not_matches,omitempty"`

	// CommandContains is a list of literal substrings.
	// The command must contain ANY of the specified substrings (OR logic).
	// Case-insensitive matching.
	// Useful for patterns that glob can't express, e.g. process substitution
	// with URLs: bash <(curl ...) where the / in URLs breaks glob * matching.
	CommandContains []string `yaml:"command_contains,omitempty"`

	// CommandEnvAssignments is a list of env var name glob patterns for shell
	// assignments in exec commands (for example, LD_PRELOAD=/x cmd,
	// env LD_PRELOAD=/x cmd, or export LD_PRELOAD=/x). It intentionally does
	// not match ordinary arguments such as printf 'LD_PRELOAD=%s'.
	CommandEnvAssignments []string `yaml:"command_env_assignments,omitempty"`

	// PathMatches is a list of glob patterns for file paths.
	PathMatches []string `yaml:"path_matches,omitempty"`

	// PathNotMatches excludes file paths from matching.
	PathNotMatches []string `yaml:"path_not_matches,omitempty"`

	// ProtectedTarget matches a path in one of the named protected_targets
	// classes. Like path_matches it applies to the path of a read, write or
	// edit call; an exec command's paths are checked as reads, and the files
	// it changes as writes, before its command rules.
	ProtectedTarget StringOrSlice `yaml:"protected_target,omitempty"`

	// targets are the groups ProtectedTarget names, set when the loaded
	// configuration is resolved.
	targets []Condition

	// LosesWork matches a git or recursive rm command that would destroy
	// work which exists nowhere else, such as uncommitted changes. The rule's
	// message is replaced by what would be lost and how to keep it.
	LosesWork bool `yaml:"loses_work,omitempty"`

	// URLMatches is a list of glob patterns for URLs.
	URLMatches []string `yaml:"url_matches,omitempty"`

	// DomainMatches is a list of glob patterns for domains.
	DomainMatches []string `yaml:"domain_matches,omitempty"`

	// ResponseMatches is a list of regex patterns for tool response bodies.
	ResponseMatches []string `yaml:"response_matches,omitempty"`

	// ResponseNotMatches excludes response bodies from matching.
	ResponseNotMatches []string `yaml:"response_not_matches,omitempty"`

	// SessionMatches is a list of glob patterns for session identity.
	// Any matching pattern triggers the rule.
	SessionMatches []string `yaml:"session_matches,omitempty"`

	// SessionNotMatches excludes sessions from matching.
	// If a session matches any of these, the rule does not apply.
	SessionNotMatches []string `yaml:"session_not_matches,omitempty"`

	// AgentDepth matches on nested sub-agent depth.
	AgentDepth *IntRangeCondition `yaml:"agent_depth,omitempty" json:"agent_depth,omitempty"`

	// ToolParamMatches matches MCP tool input parameters by glob pattern.
	// Keys are parameter names, values are glob patterns.
	// Condition matches if any specified parameter value matches.
	ToolParamMatches map[string]string `yaml:"tool_param_matches,omitempty" json:"tool_param_matches,omitempty"`

	// CallCount matches when tool invocation count within a sliding time window
	// is greater than or equal to the configured threshold.
	CallCount *CallCountCondition `yaml:"call_count,omitempty" json:"call_count,omitempty"`

	// Default, when true, makes this rule match all tool calls.
	// Use as a catch-all at the end of a rules list.
	Default bool `yaml:"default,omitempty"`
}

// TargetGroup is one group of a protected target class: paths matching any
// of Paths, unless they match one of Except. Except applies only to this
// group's Paths.
type TargetGroup struct {
	Paths  []string `yaml:"paths"`
	Except []string `yaml:"except,omitempty"`
}

// IntRangeCondition matches integer values using gte/lte/eq operators.
type IntRangeCondition struct {
	Gte *int `yaml:"gte,omitempty"`
	Lte *int `yaml:"lte,omitempty"`
	Eq  *int `yaml:"eq,omitempty"`
}

// CallCountCondition matches call frequency in a time window.
type CallCountCondition struct {
	// Tool is optional. If empty, uses the current tool being evaluated.
	Tool string `yaml:"tool,omitempty" json:"tool,omitempty"`

	// Gte is the minimum number of calls in the window to match.
	Gte int `yaml:"gte" json:"gte"`

	// Window is a duration string (e.g. "1h", "30m", "10s").
	Window string `yaml:"window" json:"window"`
}

// IsEmpty returns true if no conditions are specified.
// An empty condition with Default=false matches everything (unconditional rule).
// This is the correct runtime behavior: a rule with an empty when: block fires
// on every tool call, acting as a catch-all. Use Default=true to make this
// intent explicit.
func (c Condition) IsEmpty() bool {
	return !c.Default &&
		len(c.CommandMatches) == 0 &&
		len(c.CommandNotMatches) == 0 &&
		len(c.CommandContains) == 0 &&
		len(c.CommandEnvAssignments) == 0 &&
		len(c.PathMatches) == 0 &&
		len(c.PathNotMatches) == 0 &&
		len(c.ProtectedTarget) == 0 &&
		!c.LosesWork &&
		len(c.URLMatches) == 0 &&
		len(c.DomainMatches) == 0 &&
		len(c.ResponseMatches) == 0 &&
		len(c.ResponseNotMatches) == 0 &&
		len(c.SessionMatches) == 0 &&
		len(c.SessionNotMatches) == 0 &&
		c.AgentDepth == nil &&
		len(c.ToolParamMatches) == 0 &&
		c.CallCount == nil
}

// StringOrSlice handles YAML fields that can be either a single string
// or a list of strings.
//
//	tool: "exec"           → ["exec"]
//	tool: ["exec", "read"] → ["exec", "read"]
type StringOrSlice []string

// NotifyConfig configures webhook notifications for policy decisions.
type NotifyConfig struct {
	// URL is the webhook endpoint to send notifications to.
	URL string `yaml:"url"`

	// Platform is deprecated and ignored: every URL receives the generic JSON
	// payload. It stays so existing policy files still load under the strict
	// decoder; setting it logs a one-time deprecation warning.
	Platform string `yaml:"platform"`

	// On specifies which decision types trigger notifications.
	// Valid values: "deny", "watch", or "ask". The deprecated "log" and
	// removed policy action name "require_approval" remain notification-filter
	// aliases for compatibility. Can be a string or list of strings.
	On []string `yaml:"on"`
}

// UnmarshalYAML implements custom YAML unmarshaling for string-or-slice fields.
func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		*s = []string{value.Value}
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := value.Decode(&items); err != nil {
			return fmt.Errorf("engine: invalid tool list: %w", err)
		}
		*s = items
		return nil
	default:
		return fmt.Errorf("engine: tool must be a string or list of strings")
	}
}

// MemoryStore loads policies from an in-memory byte slice.
// Used when no config file is present and an embedded default is loaded.
type MemoryStore struct {
	data []byte
	path string
}

// NewMemoryStore creates a policy store backed by raw YAML bytes.
// path is used only for display purposes (e.g. "embedded:standard").
func NewMemoryStore(data []byte, path string) *MemoryStore {
	return &MemoryStore{data: data, path: path}
}

// Load parses the in-memory YAML configuration.
func (s *MemoryStore) Load() (*Config, error) {
	var cfg Config
	if err := safeUnmarshal(s.data, &cfg); err != nil {
		return nil, fmt.Errorf("engine: parse embedded policy: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	// Set FilePath on all policies so per-agent token policy scoping
	// can filter by profile name (e.g., "standard" from "embedded:standard").
	for i := range cfg.Policies {
		if cfg.Policies[i].FilePath == "" {
			cfg.Policies[i].FilePath = s.path
		}
	}
	return &cfg, nil
}

// Path returns the display path for this store.
func (s *MemoryStore) Path() string {
	return s.path
}

// FileStore loads policies from a YAML file on disk.
type FileStore struct {
	path string
}

// NewFileStore creates a policy store that reads from the given file path.
func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

// Load reads and parses the policy file. Returns an error if the file
// cannot be read or contains invalid YAML.
func (s *FileStore) Load() (*Config, error) {
	absPath, err := filepath.Abs(s.path)
	if err != nil {
		return nil, fmt.Errorf("engine: resolve path %q: %w", s.path, err)
	}

	if info, statErr := os.Stat(absPath); statErr == nil && info.Size() > maxPolicyFileSize {
		return nil, fmt.Errorf("engine: policy file too large (%d bytes, max %d)", info.Size(), maxPolicyFileSize)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("engine: read policy file: %w", err)
	}

	var cfg Config
	if err := safeUnmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("engine: parse policy file: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	// Set FilePath on all policies so EvaluateAndConsume and policy scoping can
	// find the source file to modify.
	for i := range cfg.Policies {
		if cfg.Policies[i].FilePath == "" {
			cfg.Policies[i].FilePath = absPath
		}
	}

	return &cfg, nil
}

// Path returns the file path this store reads from.
func (s *FileStore) Path() string {
	return s.path
}

var notifyPlatformWarning sync.Once

// warnDeprecatedNotifyPlatform logs once per process when a policy sets the
// ignored notify.platform field.
func warnDeprecatedNotifyPlatform(cfg *Config) {
	if cfg.Notify != nil && strings.TrimSpace(cfg.Notify.Platform) != "" {
		notifyPlatformWarning.Do(func() {
			slog.Warn("engine: notify.platform is deprecated and ignored; every notify URL receives the generic JSON payload (with text/content for Slack, Mattermost and Discord)")
		})
	}
}

// validate checks a policy config for structural errors.
func (cfg *Config) validate() error {
	warnDeprecatedNotifyPlatform(cfg)
	if version := strings.TrimSpace(cfg.Version); version != "" && version != "1" {
		return fmt.Errorf("engine: unsupported policy version %q", cfg.Version)
	}
	switch strings.ToLower(strings.TrimSpace(cfg.DefaultAction)) {
	case "", "allow", "deny", "ask", "watch", "log":
		// Empty is the documented implicit fail-closed default.
	default:
		return fmt.Errorf("engine: invalid default_action %q", cfg.DefaultAction)
	}

	seen := make(map[string]bool)
	cache := make(map[string]*regexp.Regexp)

	for class, groups := range cfg.ProtectedTargets {
		for index, g := range groups {
			if len(g.Paths) == 0 {
				return fmt.Errorf("engine: protected_targets %s group %d has no paths", class, index)
			}
			field := fmt.Sprintf("protected_targets %s group %d", class, index)
			if err := validateGlobPatterns(field+" paths", g.Paths); err != nil {
				return err
			}
			if err := validateGlobPatterns(field+" except", g.Except); err != nil {
				return err
			}
		}
	}

	for i, p := range cfg.Policies {
		if p.Name == "" {
			return fmt.Errorf("engine: policy at index %d has no name", i)
		}
		if seen[p.Name] {
			return fmt.Errorf("engine: duplicate policy name %q", p.Name)
		}
		seen[p.Name] = true
		if err := validatePolicy(p, cache); err != nil {
			return fmt.Errorf("engine: policy %q: %w", p.Name, err)
		}
	}

	cfg.responseRegexCache = cache
	return nil
}

// validatePolicy applies every policy-level validation and compiles response
// regexes into cache. All policy stores use this helper so a policy has the
// same validity and runtime behavior regardless of where it was loaded from.
func validatePolicy(policy Policy, cache map[string]*regexp.Regexp) error {
	if err := validatePolicyGlobPatterns(policy); err != nil {
		return err
	}

	for index, rule := range policy.Rules {
		if _, err := rule.ParseAction(); err != nil {
			return fmt.Errorf("rule %d: %w", index, err)
		}
		if rule.Webhook != nil {
			return fmt.Errorf("rule %d: %w", index, errWebhookRemoved)
		}
		if err := compileResponseRegexes(rule.When, cache); err != nil {
			return fmt.Errorf("rule %d: %w", index, err)
		}
		if err := validateCommandContains(rule.When.CommandContains); err != nil {
			return fmt.Errorf("rule %d: %w", index, err)
		}
		if err := validateCallCountCondition(rule.When.CallCount); err != nil {
			return fmt.Errorf("rule %d: %w", index, err)
		}
		// A file loaded later may extend a class, so a grant on one could widen.
		if action, _ := rule.ParseAction(); action == ActionAllow && len(rule.When.ProtectedTarget) > 0 {
			return fmt.Errorf("rule %d: protected_target cannot be used with action allow", index)
		}
	}
	return nil
}

// mergeProtectedTargets adds src's protected target groups to dst's.
func mergeProtectedTargets(dst *Config, src map[string][]TargetGroup) {
	if len(src) == 0 {
		return
	}
	merged := make(map[string][]TargetGroup, len(dst.ProtectedTargets)+len(src))
	for class, groups := range dst.ProtectedTargets {
		merged[class] = append([]TargetGroup(nil), groups...)
	}
	for class, groups := range src {
		merged[class] = append(merged[class], groups...)
	}
	dst.ProtectedTargets = merged
}

// resolveProtectedTargets points every protected_target condition at the
// groups of the classes it names. It runs on the fully merged configuration,
// so a rule may name a class another loaded file defines.
func (cfg *Config) resolveProtectedTargets() error {
	if cfg.global != nil {
		if err := cfg.global.resolveProtectedTargets(); err != nil {
			return err
		}
	}
	for i := range cfg.Policies {
		for j := range cfg.Policies[i].Rules {
			when := &cfg.Policies[i].Rules[j].When
			when.targets = nil
			if len(when.ProtectedTarget) > 0 {
				when.targets = []Condition{}
			}
			for _, class := range when.ProtectedTarget {
				groups, ok := cfg.ProtectedTargets[class]
				if !ok {
					return fmt.Errorf("engine: policy %q rule %d: unknown protected_target class %q", cfg.Policies[i].Name, j, class)
				}
				for _, g := range groups {
					when.targets = append(when.targets, Condition{PathMatches: g.Paths, PathNotMatches: g.Except})
				}
			}
		}
	}
	return nil
}

func validatePolicyGlobPatterns(policy Policy) error {
	scopePatterns := []struct {
		field    string
		patterns []string
	}{
		{"match.agent", []string{policy.Match.Agent}},
		{"match.session", []string{policy.Match.Session}},
		{"match.tool", []string(policy.Match.Tool)},
	}
	for _, item := range scopePatterns {
		if err := validateGlobPatterns(item.field, item.patterns); err != nil {
			return err
		}
	}

	for index, rule := range policy.Rules {
		condition := rule.When
		fields := []struct {
			name     string
			patterns []string
		}{
			{"command_matches", condition.CommandMatches},
			{"command_not_matches", condition.CommandNotMatches},
			{"command_env_assignments", condition.CommandEnvAssignments},
			{"path_matches", condition.PathMatches},
			{"path_not_matches", condition.PathNotMatches},
			{"url_matches", condition.URLMatches},
			{"domain_matches", condition.DomainMatches},
			{"session_matches", condition.SessionMatches},
			{"session_not_matches", condition.SessionNotMatches},
		}
		for _, item := range fields {
			if err := validateGlobPatterns(fmt.Sprintf("rule %d %s", index, item.name), item.patterns); err != nil {
				return err
			}
		}
		for parameter, pattern := range condition.ToolParamMatches {
			if err := validateGlobPatterns(fmt.Sprintf("rule %d tool_param_matches.%s", index, parameter), []string{pattern}); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCommandContains(patterns []string) error {
	for index, pattern := range patterns {
		if strings.TrimSpace(pattern) == "" {
			return fmt.Errorf("command_contains pattern %d must not be empty or whitespace-only", index)
		}
	}
	return nil
}

func compileResponseRegexes(cond Condition, cache map[string]*regexp.Regexp) error {
	patterns := append([]string{}, cond.ResponseMatches...)
	patterns = append(patterns, cond.ResponseNotMatches...)

	for _, pattern := range patterns {
		if _, ok := cache[pattern]; ok {
			continue
		}

		if err := validateResponseRegexPattern(pattern); err != nil {
			return fmt.Errorf("invalid response regex %q: %w", pattern, err)
		}
		if responseRegexBackreferencePattern.MatchString(pattern) {
			slog.Warn("engine: response regex contains backreference; pattern may be unsupported", "pattern", notify.SanitizeCommand(pattern))
		}

		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("invalid response regex %q: %w", pattern, err)
		}
		cache[pattern] = re
	}

	return nil
}

func validateCallCountCondition(cond *CallCountCondition) error {
	if cond == nil {
		return nil
	}
	if cond.Gte < 0 {
		return fmt.Errorf("call_count.gte must be >= 0")
	}
	if cond.Gte > maxCallCountThreshold {
		return fmt.Errorf("call_count.gte must be <= %d", maxCallCountThreshold)
	}
	if strings.TrimSpace(cond.Window) == "" {
		return fmt.Errorf("call_count.window is required")
	}
	dur, err := time.ParseDuration(cond.Window)
	if err != nil {
		return fmt.Errorf("invalid call_count.window %q: %w", cond.Window, err)
	}
	if dur <= 0 {
		return fmt.Errorf("call_count.window must be > 0")
	}
	if dur > maxCallCountWindow {
		return fmt.Errorf("call_count.window must be <= %s", maxCallCountWindow)
	}
	return nil
}

func validateResponseRegexPattern(pattern string) error {
	if len(pattern) > maxResponseRegexPatternLength {
		return fmt.Errorf("pattern too long (%d > %d characters)", len(pattern), maxResponseRegexPatternLength)
	}
	if hasNestedRegexQuantifiers(pattern) {
		return fmt.Errorf("nested quantifiers are not allowed")
	}
	return nil
}

func hasNestedRegexQuantifiers(pattern string) bool {
	type groupState struct {
		hasQuantifier bool
	}

	stack := make([]groupState, 0, 8)
	inClass := false
	escaped := false
	lastClosedGroupHadQuantifier := false

	for i := 0; i < len(pattern); {
		ch := pattern[i]

		if escaped {
			escaped = false
			lastClosedGroupHadQuantifier = false
			i++
			continue
		}
		if ch == '\\' {
			escaped = true
			lastClosedGroupHadQuantifier = false
			i++
			continue
		}

		if inClass {
			if ch == ']' {
				inClass = false
			}
			lastClosedGroupHadQuantifier = false
			i++
			continue
		}
		if ch == '[' {
			inClass = true
			lastClosedGroupHadQuantifier = false
			i++
			continue
		}

		if width, ok := regexQuantifierWidth(pattern, i); ok {
			if lastClosedGroupHadQuantifier {
				return true
			}
			if len(stack) > 0 {
				stack[len(stack)-1].hasQuantifier = true
			}
			lastClosedGroupHadQuantifier = false
			i += width
			continue
		}

		switch ch {
		case '(':
			stack = append(stack, groupState{})
			lastClosedGroupHadQuantifier = false
		case ')':
			if len(stack) == 0 {
				lastClosedGroupHadQuantifier = false
				i++
				continue
			}
			group := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if group.hasQuantifier && len(stack) > 0 {
				stack[len(stack)-1].hasQuantifier = true
			}
			lastClosedGroupHadQuantifier = group.hasQuantifier
		default:
			lastClosedGroupHadQuantifier = false
		}

		i++
	}

	return false
}

func regexQuantifierWidth(pattern string, i int) (int, bool) {
	if i >= len(pattern) {
		return 0, false
	}

	switch pattern[i] {
	case '*', '+', '?':
		return 1, true
	case '{':
		j := i + 1
		digits := 0
		for j < len(pattern) && pattern[j] >= '0' && pattern[j] <= '9' {
			j++
			digits++
		}
		if j < len(pattern) && pattern[j] == ',' {
			j++
			for j < len(pattern) && pattern[j] >= '0' && pattern[j] <= '9' {
				j++
				digits++
			}
		}
		if digits == 0 || j >= len(pattern) || pattern[j] != '}' {
			return 0, false
		}
		return j - i + 1, true
	default:
		return 0, false
	}
}
