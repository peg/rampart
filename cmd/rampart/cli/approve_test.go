package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestTruncate(t *testing.T) {
	tests := []struct {
		s    string
		max  int
		want string
	}{
		{"short", 10, "short"},
		{"exactly10!", 10, "exactly10!"},
		{"this is too long", 10, "this is..."},
		{"abc", 3, "abc"},
		{"abcd", 3, "..."},
	}
	for _, tt := range tests {
		got := truncate(tt.s, tt.max)
		if tt.max >= 3 && got != tt.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tt.s, tt.max, got, tt.want)
		}
	}
}

func TestResolveTokenForEndpoint(t *testing.T) {
	// Use temp dir as HOME to avoid picking up real ~/.rampart/token
	testSetHome(t, t.TempDir())
	t.Setenv("RAMPART_TOKEN", "env-tok")

	if got, source, err := resolveTokenForEndpoint("http://localhost:9090", "explicit"); err != nil || got != "explicit" || source != "flag" {
		t.Errorf("explicit token = %q/%q err=%v", got, source, err)
	}
	if got, source, err := resolveTokenForEndpoint("http://localhost:9090", ""); err != nil || got != "env-tok" || source != "env" {
		t.Errorf("environment token = %q/%q err=%v", got, source, err)
	}

	os.Unsetenv("RAMPART_TOKEN")
	if got, source, err := resolveTokenForEndpoint("http://localhost:9090", ""); err != nil || got != "" || source != "" {
		t.Errorf("empty token = %q/%q err=%v", got, source, err)
	}
}

func TestResolveApprovalRefusesRemotePersistedTokenBeforeRequest(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Setenv("RAMPART_TOKEN", "")
	if err := os.MkdirAll(filepath.Join(home, ".rampart"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".rampart", "token"), []byte("persisted-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	requests := 0
	previousClient := rampartHTTPClient
	t.Cleanup(func() { rampartHTTPClient = previousClient })
	rampartHTTPClient = newRampartHTTPClient(0)
	rampartHTTPClient.Transport = redirectTestTransport(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, fmt.Errorf("unexpected request")
	})

	cmd := &cobra.Command{}
	err := resolveApproval(cmd, "https://attacker.example", "", []string{"0123456789"}, true)
	if err == nil || !strings.Contains(err.Error(), "auto-discovered token") {
		t.Fatalf("resolveApproval error = %v, want persisted-token refusal", err)
	}
	if requests != 0 {
		t.Fatalf("sent %d request(s) before rejecting unsafe credentials", requests)
	}
}

func TestResolveAddr(t *testing.T) {
	testSetHome(t, t.TempDir())
	t.Setenv("RAMPART_API", "")
	t.Setenv("RAMPART_URL", "")
	t.Setenv("RAMPART_SERVE_URL", "")
	defaultAddr := fmt.Sprintf("http://localhost:%d", defaultServePort)

	t.Run("empty addr falls back to default", func(t *testing.T) {
		if got, err := resolveAddr(""); err != nil || got != defaultAddr {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("empty addr uses RAMPART_API override", func(t *testing.T) {
		t.Setenv("RAMPART_API", "http://custom:1234/")
		if got, err := resolveAddr(""); err != nil || got != "http://custom:1234" {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("empty addr uses serve url resolution chain", func(t *testing.T) {
		t.Setenv("RAMPART_URL", "http://proxy:7777/")
		if got, err := resolveAddr(""); err != nil || got != "http://proxy:7777" {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("empty addr uses config API override", func(t *testing.T) {
		home := t.TempDir()
		testSetHome(t, home)
		if err := os.MkdirAll(filepath.Join(home, ".rampart"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(home, ".rampart", "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("api: http://config-api:8123\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := resolveAddr(""); err != nil || got != "http://config-api:8123" {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("explicit serve-url alias resolves when url unset", func(t *testing.T) {
		home := t.TempDir()
		testSetHome(t, home)
		if err := os.MkdirAll(filepath.Join(home, ".rampart"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(home, ".rampart", "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("serve_url: http://compat-serve:8124\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := resolveAddr(""); err != nil || got != "http://compat-serve:8124" {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("explicit addr wins", func(t *testing.T) {
		t.Setenv("RAMPART_API", "http://custom:1234")
		if got, err := resolveAddr("http://other:5678"); err != nil || got != "http://other:5678" {
			t.Fatalf("got %q err=%v", got, err)
		}
	})

	t.Run("invalid config surfaces error", func(t *testing.T) {
		home := t.TempDir()
		testSetHome(t, home)
		if err := os.MkdirAll(filepath.Join(home, ".rampart"), 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(home, ".rampart", "config.yaml")
		if err := os.WriteFile(cfgPath, []byte("serveUrl: http://typo\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveAddr(""); err == nil {
			t.Fatal("expected config parse error")
		}
	})
}

func TestPendingDetailsShowsCompleteSafelyRenderedAction(t *testing.T) {
	testSetHome(t, t.TempDir())
	previousClient := rampartHTTPClient
	t.Cleanup(func() { rampartHTTPClient = previousClient })
	rampartHTTPClient = newRampartHTTPClient(0)
	command := "echo " + strings.Repeat("x", 180) + " ; echo suffix\u001b[2J\u202e"
	payload, err := json.Marshal(map[string]any{"approvals": []any{map[string]any{
		"id": "short", "command": command, "tool": "exec", "message": "review\nforged-row",
		"action": map[string]any{"version": 1, "tool": "exec", "params": map[string]any{"command": command, "targets": []string{"first", "last"}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	rampartHTTPClient.Transport = redirectTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(payload)), Header: make(http.Header)}, nil
	})
	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetOut(&output)
	if err := listPendingDetails(cmd, "http://127.0.0.1:9090", "synthetic-token", true); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if !strings.Contains(text, "suffix") || !strings.Contains(text, "last") {
		t.Fatalf("complete detail missing: %s", text)
	}
	if strings.ContainsAny(text, "\u001b\u202e") {
		t.Fatalf("unsafe terminal control in detail: %q", text)
	}
	output.Reset()
	if err := listPendingDetails(cmd, "http://127.0.0.1:9090", "synthetic-token", false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "forged-row") || !strings.Contains(output.String(), "review") || !strings.Contains(output.String(), "approve --details") {
		t.Fatalf("unsafe or inaccessible compact view: %q", output.String())
	}
}

func TestMatchPendingApproval(t *testing.T) {
	a := pendingApproval{ID: "01M8J95YAAAAAAAAAAAAAAAAAA", Tool: "exec"}
	b := pendingApproval{ID: "01M8J95YBBBBBBBBBBBBBBBBBB", Tool: "exec"}
	c := pendingApproval{ID: "01ZZZZZZCCCCCCCCCCCCCCCCCC", Tool: "exec"}
	tests := []struct {
		name    string
		pending []pendingApproval
		args    []string
		want    string
		wantErr string
	}{
		{"unique short prefix", []pendingApproval{a, c}, []string{"01M8J95Y"}, a.ID, ""},
		{"lowercase prefix", []pendingApproval{a, c}, []string{"01m8j95y"}, a.ID, ""},
		{"full id", []pendingApproval{a, b}, []string{b.ID}, b.ID, ""},
		{"ambiguous prefix", []pendingApproval{a, b, c}, []string{"01M8J95Y"}, "", "ambiguous"},
		{"no match", []pendingApproval{a}, []string{"01QQ"}, "", "no pending approval matches"},
		{"no arg one pending", []pendingApproval{c}, nil, c.ID, ""},
		{"no arg none pending", nil, nil, "", "no pending approvals"},
		{"no arg several pending", []pendingApproval{a, c}, nil, "", "2 approvals pending; specify an approval ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := matchPendingApproval(tt.pending, tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(tt.wantErr, "pending;") && !strings.Contains(err.Error(), c.ID) {
					t.Fatalf("several-pending error must list IDs: %v", err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q err=%v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestApproveResolvesShortIDAndEscapesPath(t *testing.T) {
	testSetHome(t, t.TempDir())
	previousClient := rampartHTTPClient
	t.Cleanup(func() { rampartHTTPClient = previousClient })
	rampartHTTPClient = newRampartHTTPClient(0)
	list, _ := json.Marshal(map[string]any{"approvals": []any{
		map[string]any{"id": "01M8J95YAAAAAAAAAAAAAAAAAA"},
		map[string]any{"id": "odd/id?x"},
	}})
	var posted []string
	rampartHTTPClient.Transport = redirectTestTransport(func(r *http.Request) (*http.Response, error) {
		body := []byte("{}")
		if r.Method == http.MethodGet {
			body = list
		} else {
			posted = append(posted, r.URL.EscapedPath())
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	})

	for _, args := range [][]string{{"01M8J95Y"}, {"odd/"}} {
		cmd := &cobra.Command{}
		cmd.SetContext(context.Background())
		cmd.SetOut(io.Discard)
		if err := resolveApproval(cmd, "http://127.0.0.1:9090", "synthetic-token", args, true); err != nil {
			t.Fatalf("resolveApproval(%q): %v", args, err)
		}
	}
	want := []string{"/v1/approvals/01M8J95YAAAAAAAAAAAAAAAAAA/resolve", "/v1/approvals/odd%2Fid%3Fx/resolve"}
	if fmt.Sprint(posted) != fmt.Sprint(want) {
		t.Fatalf("posted paths = %q, want %q", posted, want)
	}

	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	posted = nil
	err := resolveApproval(cmd, "http://127.0.0.1:9090", "synthetic-token", []string{""}, false)
	if err == nil || !strings.Contains(err.Error(), "approval ID is empty") || len(posted) != 0 {
		t.Fatalf("empty ID: err=%v posted=%q", err, posted)
	}
}

// Bare 'rampart approve' lists pending approvals, approving only when exactly
// one is waiting; --list and the old 'pending' name never approve.
func TestBareApproveListsUnlessOnePending(t *testing.T) {
	a := map[string]any{"id": "01M8J95YAAAAAAAAAAAAAAAAAA", "tool": "exec", "command": "npm publish"}
	b := map[string]any{"id": "01ZZZZZZCCCCCCCCCCCCCCCCCC", "tool": "exec", "command": "git push"}
	for _, tc := range []struct {
		name    string
		args    []string
		pending []any
		posted  int
		want    string
	}{
		{"none", []string{"approve"}, nil, 0, "No pending approvals."},
		{"several", []string{"approve"}, []any{a, b}, 0, "git push"},
		{"one", []string{"approve"}, []any{a}, 1, "approved"},
		{"list one", []string{"approve", "--list"}, []any{a}, 0, "npm publish"},
		{"pending alias", []string{"pending"}, []any{a}, 0, "npm publish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testSetHome(t, t.TempDir())
			t.Setenv("RAMPART_TOKEN", "synthetic-token")
			previousClient := rampartHTTPClient
			t.Cleanup(func() { rampartHTTPClient = previousClient })
			rampartHTTPClient = newRampartHTTPClient(0)
			list, _ := json.Marshal(map[string]any{"approvals": tc.pending})
			posted := 0
			rampartHTTPClient.Transport = redirectTestTransport(func(r *http.Request) (*http.Response, error) {
				body := []byte("{}")
				if r.Method == http.MethodGet {
					body = list
				} else {
					posted++
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
			})
			stdout, _, err := runCLI(t, append(tc.args, "--serve-url", "http://127.0.0.1:9090")...)
			if err != nil {
				t.Fatal(err)
			}
			if posted != tc.posted || !strings.Contains(stdout, tc.want) {
				t.Fatalf("posted %d resolutions, want %d; output:\n%s", posted, tc.posted, stdout)
			}
		})
	}
}
