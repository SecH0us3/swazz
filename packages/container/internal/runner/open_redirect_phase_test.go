// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/openredirect"
	"swazz-engine/internal/swagger"
)

func newOpenRedirectRunner(t *testing.T, baseURL string, profiles ...swagger.FuzzingProfile) *Runner {
	t.Helper()
	cfg := &swagger.Config{
		BaseURL:   baseURL,
		Endpoints: []swagger.EndpointConfig{{Method: "GET", Path: "/files/{name}"}},
		Settings:  swagger.Settings{Profiles: profiles, TimeoutMs: 5000},
	}
	cfg.Security.AllowPrivateIPs = true
	r := New(cfg, nil)
	t.Cleanup(r.Close)
	return r
}

func TestOpenRedirectProbes_OnlyWithMaliciousProfile(t *testing.T) {
	t.Parallel()
	assert.Empty(t, newOpenRedirectRunner(t, "http://target.test", swagger.ProfileRandom).openRedirectProbes())
	assert.Empty(t, newOpenRedirectRunner(t, "grpc://target.test", swagger.ProfileMalicious).openRedirectProbes())

	probes := newOpenRedirectRunner(t, "http://target.test", swagger.ProfileMalicious).openRedirectProbes()
	assert.Contains(t, probes, "/%2fevil.com", "the canonical https://target/%2fevil.com probe")
	assert.Contains(t, probes, "/files/%2fevil.com")
}

func TestSendOpenRedirectProbe(t *testing.T) {
	t.Parallel()
	var evilHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host == openredirect.CanaryHost {
			evilHits.Add(1)
		}
		switch req.URL.RawPath {
		case "/%2fevil.com": // vulnerable: echoes the decoded path back as a trailing-slash redirect
			http.Redirect(w, req, req.URL.Path+"/", http.StatusMovedPermanently)
		case "/%2f%2fevil.com": // safe: keeps the redirect on its own origin
			w.Header().Set("Location", req.URL.RawPath+"/")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)

	r := newOpenRedirectRunner(t, srv.URL, swagger.ProfileMalicious)
	client := *r.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	headers := map[string]string{"Authorization": "Bearer x"}

	vuln := r.sendOpenRedirectProbe(context.Background(), &client, srv.URL, "/%2fevil.com", headers, nil, 5000)
	require.NotNil(t, vuln)
	assert.Equal(t, http.StatusMovedPermanently, vuln.Status)
	assert.Equal(t, "/%2fevil.com", vuln.RequestURI)
	require.Len(t, vuln.AnalyzerFindings, 1)
	f := vuln.AnalyzerFindings[0]
	assert.Equal(t, openredirect.RuleID, f.RuleID)
	assert.Equal(t, []string{"CWE-601"}, f.CWEIDs)
	assert.Contains(t, f.Evidence, "Location: //evil.com/")

	safe := r.sendOpenRedirectProbe(context.Background(), &client, srv.URL, "/%2f%2fevil.com", headers, nil, 5000)
	require.NotNil(t, safe)
	assert.Equal(t, http.StatusMovedPermanently, safe.Status)
	assert.Empty(t, safe.AnalyzerFindings)

	assert.Zero(t, evilHits.Load(), "the redirect must never be followed")
}
