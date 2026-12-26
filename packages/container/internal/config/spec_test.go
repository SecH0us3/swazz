// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/swagger"
)

func TestFetchSpec_LocalFile(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "swagger.json")
	content := []byte(`{"openapi":"3.0.0","info":{"title":"Test","version":"1.0"}}`)
	require.NoError(t, os.WriteFile(filePath, content, 0600))

	data, err := fetchSpec(context.Background(), filePath, nil, false)
	require.NoError(t, err)
	assert.JSONEq(t, string(content), string(data))
}

func TestFetchSpec_RemoteURL(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"swagger":"2.0","info":{"title":"Remote","version":"1.0"}}`))
	}))
	defer ts.Close()

	data, err := fetchSpec(context.Background(), ts.URL+"/swagger.json", nil, true)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"Remote"`)
}

func TestReadRegularFileLimited_SymlinkToRegularFile(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.json")
	link := filepath.Join(tmpDir, "link.json")
	content := []byte(`{"openapi":"3.0.0","info":{"title":"Sym","version":"1.0"}}`)
	require.NoError(t, os.WriteFile(target, content, 0600))
	require.NoError(t, os.Symlink(target, link))

	data, err := ReadRegularFileLimited(link, MaxLocalSpecBytes)
	require.NoError(t, err)
	assert.JSONEq(t, string(content), string(data))

	// Broken symlink or directory must be rejected.
	broken := filepath.Join(tmpDir, "broken.json")
	require.NoError(t, os.Symlink(filepath.Join(tmpDir, "missing.json"), broken))
	_, err = ReadRegularFileLimited(broken, MaxLocalSpecBytes)
	require.Error(t, err)

	_, err = ReadRegularFileLimited(tmpDir, MaxLocalSpecBytes)
	require.Error(t, err)
}

func TestFetchSpec_StrictVsNonStrictSizeLimit(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "big.json")
	content := []byte(`{"openapi":"3.0.0","info":{"title":"Big","version":"1.0"}}`)
	require.NoError(t, os.WriteFile(filePath, content, 0600))

	// Non-strict mode (CLI swazz-engine start) ignores MaxLocalFileBytes.
	data, err := fetchSpec(context.Background(), filePath, nil, false, BuildOptions{
		StrictLocalFiles:  false,
		MaxLocalFileBytes: 10,
	})
	require.NoError(t, err)
	assert.JSONEq(t, string(content), string(data))

	// Strict mode (MCP) enforces MaxLocalFileBytes.
	_, err = fetchSpec(context.Background(), filePath, nil, false, BuildOptions{
		StrictLocalFiles:  true,
		MaxLocalFileBytes: 10,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds maximum size")
}

func TestBuildRunnerConfigWithOptions_StrictProto(t *testing.T) {
	tmpDir := t.TempDir()
	protoPath := filepath.Join(tmpDir, "svc.proto")
	protoContent := `syntax = "proto3";
package test;
service Echo {
  rpc Ping (PingReq) returns (PingResp);
}
message PingReq { string msg = 1; }
message PingResp { string msg = 1; }
`
	require.NoError(t, os.WriteFile(protoPath, []byte(protoContent), 0600))

	cfg, err := BuildRunnerConfigWithOptions(context.Background(), &CliConfig{
		SwaggerURLs: []string{protoPath},
		BaseURL:     "grpc://localhost:50051",
	}, BuildOptions{
		StrictLocalFiles:  true,
		MaxLocalFileBytes: MaxLocalSpecBytes,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, cfg.Endpoints)

	_, err = BuildRunnerConfigWithOptions(context.Background(), &CliConfig{
		SwaggerURLs: []string{protoPath},
		BaseURL:     "grpc://localhost:50051",
	}, BuildOptions{
		StrictLocalFiles:  true,
		MaxLocalFileBytes: 10,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds maximum size")
}

func TestBuildRunnerConfigWithOptions_InvalidHTTPProtoReturnsParseError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("not a valid proto file {{{"))
	}))
	defer ts.Close()

	_, err := BuildRunnerConfigWithOptions(context.Background(), &CliConfig{
		SwaggerURLs: []string{ts.URL + "/broken.proto"},
		BaseURL:     "grpc://localhost:50051",
		Security:    swagger.SecurityConfig{AllowPrivateIPs: true},
	}, BuildOptions{
		StrictLocalFiles:  true,
		MaxLocalFileBytes: MaxLocalSpecBytes,
	})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "%!w(<nil>)")
	assert.Contains(t, err.Error(), "failed to parse proto file")
}
