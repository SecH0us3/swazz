// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
)

// MaxMessageBytes bounds incoming JSON-RPC messages (4 MiB) instead of
// bufio.Scanner's 64 KiB default.
const MaxMessageBytes = 4 * 1024 * 1024

// Server implements newline-delimited JSON-RPC 2.0 over stdin/stdout for MCP.
type Server struct {
	in      io.Reader
	out     io.Writer
	outMu   sync.Mutex
	tools   *ToolRegistry
	version string
}

// NewServer creates an MCP stdio server writing JSON-RPC responses strictly to out.
func NewServer(in io.Reader, out io.Writer, manager *Manager, store *Store, version string) *Server {
	if version == "" {
		version = "dev"
	}
	return &Server{
		in:      in,
		out:     out,
		tools:   NewToolRegistry(manager, store),
		version: version,
	}
}

// Run processes JSON-RPC messages from in until EOF, read error, or ctx cancellation.
func (s *Server) Run(ctx context.Context) error {
	type lineMsg struct {
		data []byte
		err  error
	}
	lines := make(chan lineMsg, 16)

	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(s.in)
		scanner.Buffer(make([]byte, 64*1024), MaxMessageBytes)
		for scanner.Scan() {
			raw := bytes.TrimSpace(scanner.Bytes())
			if len(raw) == 0 {
				continue
			}
			cp := make([]byte, len(raw))
			copy(cp, raw)
			select {
			case lines <- lineMsg{data: cp}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
			select {
			case lines <- lineMsg{err: err}:
			case <-ctx.Done():
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-lines:
			if !ok {
				return nil
			}
			if msg.err != nil {
				if errors.Is(msg.err, bufio.ErrTooLong) {
					_ = s.writeResponse(RPCResponse{
						JSONRPC: JSONRPCVersion,
						ID:      json.RawMessage("null"),
						Error: &RPCError{
							Code:    CodeInvalidRequest,
							Message: "message exceeds maximum size limit (4 MiB)",
						},
					})
				}
				return msg.err
			}
			s.handleMessage(ctx, msg.data)
		}
	}
}

func (s *Server) handleMessage(ctx context.Context, raw []byte) {
	var req RPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = s.writeResponse(RPCResponse{
			JSONRPC: JSONRPCVersion,
			ID:      json.RawMessage("null"),
			Error: &RPCError{
				Code:    CodeParseError,
				Message: "parse error",
			},
		})
		return
	}

	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		if !req.IsNotification() {
			_ = s.writeResponse(RPCResponse{
				JSONRPC: JSONRPCVersion,
				ID:      req.ID,
				Error: &RPCError{
					Code:    CodeInvalidRequest,
					Message: "invalid JSON-RPC 2.0 request",
				},
			})
		}
		return
	}

	// Notifications receive no JSON-RPC response.
	if req.IsNotification() {
		return
	}

	resp := RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      req.ID,
	}

	switch req.Method {
	case "initialize":
		var params InitializeParams
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		protoVer := DefaultProtocolVersion
		if params.ProtocolVersion != "" {
			protoVer = params.ProtocolVersion
		}
		resp.Result = InitializeResult{
			ProtocolVersion: protoVer,
			Capabilities: ServerCapabilities{
				Tools: &ToolsCapability{ListChanged: false},
			},
			ServerInfo: ServerInfo{
				Name:    "swazz-mcp",
				Version: s.version,
			},
		}

	case "ping":
		resp.Result = map[string]any{}

	case "tools/list":
		resp.Result = ToolsListResult{
			Tools: s.tools.Definitions(),
		}

	case "tools/call":
		var params ToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			resp.Error = &RPCError{
				Code:    CodeInvalidParams,
				Message: "invalid tools/call params: name is required",
			}
		} else {
			resp.Result = s.tools.Call(ctx, params.Name, params.Arguments)
		}

	default:
		resp.Error = &RPCError{
			Code:    CodeMethodNotFound,
			Message: "method not found: " + req.Method,
		}
	}

	_ = s.writeResponse(resp)
}

func (s *Server) writeResponse(resp RPCResponse) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, err = s.out.Write(b)
	return err
}
