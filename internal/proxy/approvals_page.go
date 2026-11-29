// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package proxy

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The approvals page is one static HTML file. It holds no data: in admin mode
// it reads the admin token from the URL fragment (never sent to the server)
// and calls the /v1 APIs with an Authorization header; in signed mode it uses
// the ?id=&sig=&exp= capability from an approval notification link.
//
//go:embed approvals.html
var approvalsPageHTML string

func (s *Server) handleApprovalsPage(w http.ResponseWriter, _ *http.Request) {
	nonce := newCSPNonce()
	page := strings.ReplaceAll(approvalsPageHTML, "<script>", `<script nonce="`+nonce+`">`)
	page = strings.ReplaceAll(page, "<style>", `<style nonce="`+nonce+`">`)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; "+
		"connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	setNoStorePageHeaders(h)
	_, _ = w.Write([]byte(page))
}

// handleSignedLinkRedirect sends signed notification links, which point at
// the resolve path, to the approvals page. GET never changes approval state.
func (s *Server) handleSignedLinkRedirect(w http.ResponseWriter, r *http.Request) {
	q := url.Values{"id": {r.PathValue("id")}, "sig": {r.URL.Query().Get("sig")}, "exp": {r.URL.Query().Get("exp")}}
	setNoStorePageHeaders(w.Header())
	http.Redirect(w, r, "/approvals?"+q.Encode(), http.StatusFound)
}

func setNoStorePageHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

func newCSPNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("proxy: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// signedLinkRequest reports whether the request presents a signed approval
// link (?sig=&exp=) that this server could have issued.
func (s *Server) signedLinkRequest(r *http.Request) bool {
	q := r.URL.Query()
	return s.signer != nil && q.Get("sig") != "" && q.Get("exp") != ""
}

// validSignedApprovalLink reports whether the request carries a valid,
// unexpired signature for id. It never consults the approval store, so an
// unsigned caller learns nothing about which approval IDs exist.
func (s *Server) validSignedApprovalLink(r *http.Request, id string) bool {
	if s.signer == nil {
		return false
	}
	sig := r.URL.Query().Get("sig")
	exp, err := strconv.ParseInt(r.URL.Query().Get("exp"), 10, 64)
	return sig != "" && err == nil && s.signer.ValidateSignature(id, sig, exp)
}
