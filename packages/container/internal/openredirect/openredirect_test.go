// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package openredirect

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
)

func TestProbeURLKeepsEncodedSlash(t *testing.T) {
	u, err := ProbeURL("https://example.com/api/v1", "", "/%2fevil.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := u.String(); got != "https://example.com/%2fevil.com" {
		t.Fatalf("probe URL = %q", got)
	}
	if got := u.RequestURI(); got != "/%2fevil.com" {
		t.Fatalf("request URI = %q, want the %%2f kept on the wire", got)
	}
	if _, err := ProbeURL("grpc://example.com", "", "/%2fevil.com"); err == nil {
		t.Fatal("non-HTTP base URL must be refused")
	}
}

func TestPrefixes(t *testing.T) {
	got := Prefixes("https://example.com/api/", []string{
		"/files/{name}", "/users", "/users/{id}/avatar", "/a/b/c", "mcp://tool/x",
	})
	want := []string{"", "/api", "/api/files", "/api/users", "/api/a/b"}
	if !slices.Equal(got, want) {
		t.Fatalf("Prefixes = %q, want %q", got, want)
	}

	many := make([]string, 100)
	for i := range many {
		many[i] = fmt.Sprintf("/p%d/x", i)
	}
	if n := len(Prefixes("https://example.com", many)); n != MaxPrefixes {
		t.Fatalf("len(Prefixes) = %d, want cap %d", n, MaxPrefixes)
	}
}

func TestRedirected(t *testing.T) {
	req, _ := url.Parse("https://example.com/%2fevil.com")
	cases := []struct {
		name   string
		status int
		loc    string
		want   bool
	}{
		{"protocol-relative", 301, "//evil.com/", true},
		{"absolute", 302, "https://evil.com", true},
		{"subdomain", 302, "http://a.evil.com/x", true},
		{"backslash", 301, "/\\evil.com", true},
		{"leading whitespace and tab", 302, " \t//evil.com", true},
		{"trailing dot", 302, "//EVIL.com./", true},
		{"triple slash", 301, "///evil.com/", true},
		{"scheme with extra slashes", 302, "https:///evil.com", true},
		{"other scheme with one slash", 302, "http:/evil.com", true},
		{"other scheme without slashes", 302, "http:evil.com", true},
		{"same scheme with one slash", 302, "https:/evil.com", false},
		{"same scheme without slashes", 302, "https:evil.com", false},
		{"mixed slashes", 302, "/\\/evil.com", true},
		{"same-origin encoded path", 301, "/%2fevil.com/", false},
		{"same-origin path", 301, "/evil.com", false},
		{"userinfo trick", 302, "//evil.com@example.com/", false},
		{"suffix trick", 302, "https://evil.com.example.com/", false},
		{"lookalike", 302, "https://notevil.com/", false},
		{"other foreign host", 302, "https://sso.example.org/", false},
		{"not a redirect", 200, "//evil.com/", false},
		{"javascript scheme", 302, "javascript://evil.com/%0aalert(1)", false},
		{"empty", 302, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := Redirected(req, tc.status, tc.loc); got != tc.want {
				t.Fatalf("Redirected(%d, %q) = %v, want %v", tc.status, tc.loc, got, tc.want)
			}
		})
	}
}

// TestProbeAgainstServer sends the canonical probe through net/http to a server that echoes the
// decoded path back as a trailing-slash redirect — the classic vulnerable handler.
func TestProbeAgainstServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "/%2fevil.com" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently) // "//evil.com/"
	}))
	defer srv.Close()

	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u, err := ProbeURL(srv.URL, "", Variants()[0])
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(u.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	dest, ok := Redirected(u, resp.StatusCode, resp.Header.Get("Location"))
	if !ok {
		t.Fatalf("not detected: status %d Location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if dest != "http://evil.com/" {
		t.Fatalf("destination = %q", dest)
	}
}
