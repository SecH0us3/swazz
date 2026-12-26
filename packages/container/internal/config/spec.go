// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package config

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"swazz-engine/internal/graphql"
	"swazz-engine/internal/security"
	"swazz-engine/internal/swagger"
	"time"
)

// MaxLocalSpecBytes caps local config/spec file reads (10 MiB).
const MaxLocalSpecBytes = 10 * 1024 * 1024

// ReadRegularFileLimited validates that path resolves to a regular file
// (rejecting FIFOs, devices, directories, and broken/non-regular symlinks)
// and reads at most maxBytes.
func ReadRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxLocalSpecBytes
	}
	cleanPath := filepath.Clean(path)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file %q", filepath.Base(cleanPath))
	}
	f, err := os.Open(cleanPath) // #nosec G304 -- validated local regular file
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file %q", filepath.Base(cleanPath))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d bytes)", filepath.Base(cleanPath), maxBytes)
	}
	return data, nil
}

func fetchSpec(ctx context.Context, urlStr string, headers map[string]string, allowPrivate bool, opts ...BuildOptions) (json.RawMessage, error) {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		var opt BuildOptions
		if len(opts) > 0 {
			opt = opts[0]
		}
		if opt.StrictLocalFiles {
			return ReadRegularFileLimited(urlStr, opt.MaxLocalFileBytes)
		}
		return os.ReadFile(urlStr) // #nosec G304 -- path is a CLI-supplied swagger spec path
	}

	client := security.NewSSRFProtectedClient(30*time.Second, allowPrivate)
	defer client.CloseIdleConnections() // a client per fetch: do not leave its pool behind
	return swagger.FetchRemoteSpec(ctx, client, urlStr, headers, graphql.IntrospectionQuery)
}
