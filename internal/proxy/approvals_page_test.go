// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/peg/rampart/internal/approval"
	"github.com/peg/rampart/internal/engine"
	"github.com/peg/rampart/internal/signing"
)

const approvalLinkTestKey = "0123456789abcdef0123456789abcdef"

func newApprovalLinkServer(t *testing.T) (*Server, *signing.Signer, *mockSink) {
	t.Helper()
	signer := signing.NewSigner([]byte(approvalLinkTestKey))
	sink := &mockSink{}
	srv := New(buildApprovalEngine(t), sink, WithToken("secret-token"), WithMode("enforce"), WithSigner(signer))
	t.Cleanup(srv.approvals.Close)
	return srv, signer, sink
}

// signedQuery returns the ?sig=&exp= query of a notification link for req.
func signedQuery(t *testing.T, signer *signing.Signer, req *approval.Request) string {
	t.Helper()
	parsed, err := url.Parse(signer.SignURL("http://localhost", req.ID, req.ExpiresAt.UTC()))
	require.NoError(t, err)
	return "?" + parsed.RawQuery
}

func serve(srv *Server, req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	srv.handler().ServeHTTP(rr, req)
	return rr
}

func TestApprovalsPage_ServedWithStrictHeadersAndNoExternalResources(t *testing.T) {
	srv, _, _ := newApprovalLinkServer(t)
	nonces := map[string]bool{}
	for _, path := range []string{"/", "/approvals", "/approvals?id=x&sig=y&exp=1"} {
		rr := serve(srv, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, rr.Code, path)
		h := rr.Header()
		assert.Equal(t, "text/html; charset=utf-8", h.Get("Content-Type"))
		assert.Equal(t, "no-store", h.Get("Cache-Control"))
		assert.Equal(t, "no-referrer", h.Get("Referrer-Policy"))
		assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
		assert.Equal(t, "DENY", h.Get("X-Frame-Options"))

		csp := h.Get("Content-Security-Policy")
		m := regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]+)'`).FindStringSubmatch(csp)
		require.Len(t, m, 2, csp)
		nonce := m[1]
		nonces[nonce] = true
		for _, directive := range []string{"default-src 'none'", "style-src 'nonce-" + nonce + "'", "connect-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
			assert.Contains(t, csp, directive)
		}
		assert.NotContains(t, csp, "unsafe-inline")

		body := rr.Body.String()
		assert.Equal(t, 1, strings.Count(body, `<script nonce="`+nonce+`">`))
		assert.Equal(t, 1, strings.Count(body, `<style nonce="`+nonce+`">`))
		assert.NotContains(t, body, "<script>")
		assert.NotContains(t, body, "<style>")
		for _, external := range []string{"http://", "https://", "//fonts", "src=", "href=", "@import", "url("} {
			assert.NotContains(t, body, external, "page must not load external resources")
		}
		assert.Contains(t, body, `name="viewport"`)
	}
	assert.Len(t, nonces, 3, "each response gets a fresh nonce")
}

func TestApprovalsPage_TokenNeverInQueryOrServerHTML(t *testing.T) {
	srv, _, _ := newApprovalLinkServer(t)
	body := serve(srv, httptest.NewRequest(http.MethodGet, "/approvals", nil)).Body.String()
	assert.NotContains(t, body, "secret-token", "the page must not embed the admin token")
	assert.Contains(t, approvalsPageHTML, "location.hash")
	assert.Contains(t, approvalsPageHTML, "history.replaceState(")
	assert.Contains(t, approvalsPageHTML, "'Authorization'")
	assert.NotContains(t, approvalsPageHTML, "?token=")
	assert.NotContains(t, approvalsPageHTML, "EventSource", "the page polls; it does not use SSE")
}

func TestApprovalsPage_DashboardRedirects(t *testing.T) {
	srv, _, _ := newApprovalLinkServer(t)
	for _, path := range []string{"/dashboard", "/dashboard/", "/dashboard/index.html"} {
		rr := serve(srv, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusMovedPermanently, rr.Code, path)
		assert.Equal(t, "/approvals", rr.Header().Get("Location"), path)
	}
	rr := serve(srv, httptest.NewRequest(http.MethodGet, "/nope", nil))
	assert.Equal(t, http.StatusNotFound, rr.Code)
}

func TestApprovalsPage_SignedLinkRedirectsWithoutResolving(t *testing.T) {
	srv, signer, sink := newApprovalLinkServer(t)
	pending, err := srv.approvals.Create(engine.ToolCall{Tool: "exec"}, engine.Decision{})
	require.NoError(t, err)
	query := signedQuery(t, signer, pending)

	rr := serve(srv, httptest.NewRequest(http.MethodGet, "/v1/approvals/"+pending.ID+"/resolve"+query, nil))
	require.Equal(t, http.StatusFound, rr.Code)
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	assert.Equal(t, "no-referrer", rr.Header().Get("Referrer-Policy"))
	loc, err := url.Parse(rr.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "/approvals", loc.Path)
	orig, _ := url.ParseQuery(strings.TrimPrefix(query, "?"))
	assert.Equal(t, pending.ID, loc.Query().Get("id"))
	assert.Equal(t, orig.Get("sig"), loc.Query().Get("sig"))
	assert.Equal(t, orig.Get("exp"), loc.Query().Get("exp"))

	unchanged, _ := srv.approvals.Get(pending.ID)
	assert.Equal(t, approval.StatusPending, unchanged.Status, "GET must never resolve an approval")
	assert.Empty(t, sink.snapshot())
}

func TestApprovalsPage_SignedReadShowsOnlyThatApproval(t *testing.T) {
	srv, signer, _ := newApprovalLinkServer(t)
	pending, err := srv.approvals.Create(engine.ToolCall{
		Tool: "exec", Agent: "claude-code", WorkDir: "/work/project",
		Params: map[string]any{"command": "echo token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	}, engine.Decision{})
	require.NoError(t, err)
	other, err := srv.approvals.Create(engine.ToolCall{Tool: "exec", Params: map[string]any{"command": "other"}}, engine.Decision{})
	require.NoError(t, err)
	query := signedQuery(t, signer, pending)

	rr := serve(srv, httptest.NewRequest(http.MethodGet, "/v1/approvals/"+pending.ID+query, nil))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	assert.Equal(t, pending.ID, got["id"])
	assert.Equal(t, "/work/project", got["cwd"])
	assert.Equal(t, "pending", got["status"])
	assert.NotContains(t, rr.Body.String(), "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

	expired := signer.SignURL("", pending.ID, time.Now().Add(-time.Minute))
	expiredQuery := expired[strings.Index(expired, "?"):]
	for name, path := range map[string]string{
		"forged":       "/v1/approvals/" + pending.ID + "?sig=forged&exp=9999999999",
		"bad exp":      "/v1/approvals/" + pending.ID + "?sig=x&exp=soon",
		"expired":      "/v1/approvals/" + pending.ID + expiredQuery,
		"other id":     "/v1/approvals/" + other.ID + query,
		"unsigned":     "/v1/approvals/" + pending.ID,
		"list via sig": "/v1/approvals" + query,
	} {
		rr := serve(srv, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusUnauthorized, rr.Code, name)
		assert.NotContains(t, rr.Body.String(), "claude-code", name)
	}
	unknown := signer.SignURL("", "01UNKNOWNAPPROVALID0000000", time.Now().Add(time.Hour))
	unknownPath := "/v1/approvals/01UNKNOWNAPPROVALID0000000" + unknown[strings.Index(unknown, "?"):]
	assert.Equal(t, http.StatusNotFound, serve(srv, httptest.NewRequest(http.MethodGet, unknownPath, nil)).Code)
}

func TestApprovalsPage_SignedResolveIsSingleUseWithoutPersist(t *testing.T) {
	srv, signer, sink := newApprovalLinkServer(t)
	pending, err := srv.approvals.Create(engine.ToolCall{Tool: "exec"}, engine.Decision{})
	require.NoError(t, err)
	other, err := srv.approvals.Create(engine.ToolCall{Tool: "exec", Params: map[string]any{"command": "other"}}, engine.Decision{})
	require.NoError(t, err)
	query := signedQuery(t, signer, pending)
	post := func(id, query, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/approvals/"+id+"/resolve"+query, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		return serve(srv, req)
	}

	persist := post(pending.ID, query, `{"approved":true,"persist":true}`)
	assert.Equal(t, http.StatusForbidden, persist.Code)
	assert.Equal(t, http.StatusUnauthorized, post(other.ID, query, `{"approved":true}`).Code, "a signature for one approval cannot resolve another")
	assert.Equal(t, http.StatusUnauthorized, post(pending.ID, "?sig=forged&exp=9999999999", `{"approved":true}`).Code)

	ok := post(pending.ID, query, `{"approved":true,"resolved_by":"admin"}`)
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Equal(t, fmt.Sprintf(`{"approved":true,"id":%q,"persisted":false,"status":"approved"}`+"\n", pending.ID), ok.Body.String())
	resolved, _ := srv.approvals.Get(pending.ID)
	assert.Equal(t, "signed-link", resolved.ResolvedBy)

	gone := post(pending.ID, query, `{"approved":false}`)
	assert.Equal(t, http.StatusGone, gone.Code)
	final, _ := srv.approvals.Get(pending.ID)
	assert.Equal(t, approval.StatusApproved, final.Status, "replay must not change the decision")
	assert.Len(t, sink.snapshot(), 1)
	still, _ := srv.approvals.Get(other.ID)
	assert.Equal(t, approval.StatusPending, still.Status)
}

func TestApprovalsList_IncludesCWD(t *testing.T) {
	srv, _, _ := newApprovalLinkServer(t)
	_, err := srv.approvals.Create(engine.ToolCall{Tool: "exec", WorkDir: "/work/project", Params: map[string]any{"command": "ls"}}, engine.Decision{})
	require.NoError(t, err)
	_, err = srv.approvals.Create(engine.ToolCall{Tool: "exec", Params: map[string]any{"command": "pwd", "cwd": "/from/params"}}, engine.Decision{})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/approvals", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rr := serve(srv, req)
	require.Equal(t, http.StatusOK, rr.Code)
	var resp struct {
		Approvals []map[string]any `json:"approvals"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	cwds := map[any]bool{}
	for _, item := range resp.Approvals {
		cwds[item["cwd"]] = true
	}
	assert.Equal(t, map[any]bool{"/work/project": true, "/from/params": true}, cwds)
}
