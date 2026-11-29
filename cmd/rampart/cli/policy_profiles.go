package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

var builtInProfiles = map[string]bool{
	"standard.yaml":               true,
	"paranoid.yaml":               true,
	"yolo.yaml":                   true,
	"block-prompt-injection.yaml": true,
	"research-agent.yaml":         true,
	"mcp-server.yaml":             true,
	"openclaw.yaml":               true,
	"guard.yaml":                  true,
	"production-guard.yaml":       true,
}

const (
	managedPolicyVersionPrefix = "# rampart-policy-version: "
	managedPolicyHashPrefix    = "# rampart-policy-sha256: "
)

func parseManagedPolicyHeaders(data []byte) (version, contentHash string, content []byte) {
	content = data
	for len(content) > 0 {
		idx := bytes.IndexByte(content, '\n')
		if idx < 0 {
			break
		}
		line := string(content[:idx])
		switch {
		case strings.HasPrefix(line, managedPolicyVersionPrefix):
			if version != "" {
				return version, contentHash, content
			}
			version = strings.TrimSpace(strings.TrimPrefix(line, managedPolicyVersionPrefix))
		case strings.HasPrefix(line, managedPolicyHashPrefix):
			if contentHash != "" {
				return version, contentHash, content
			}
			contentHash = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, managedPolicyHashPrefix)))
		default:
			return version, contentHash, content
		}
		content = content[idx+1:]
	}
	return version, contentHash, content
}

// upgradeStandardPolicies moves unedited copies of built-in profiles out of
// ~/.rampart/policies; built-in profiles load from the binary, so a copy only
// goes stale. Edited files and the user's own files are never touched.
func upgradeStandardPolicies(out io.Writer, dryRun bool) error {
	if err := moveAsideBuiltInCopies(out, dryRun); err != nil {
		return err
	}
	if !dryRun {
		// Installs set up before setup records existed get them here, while
		// their hooks are still in place.
		if home, err := os.UserHomeDir(); err == nil {
			recordObservedIntegrations(home)
		}
		fmt.Fprintf(out, "Policy: %s\n", describeBuiltInPolicy())
	}
	return nil
}
