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
	"strings"
	"sync"
	"time"
)

// MaxMessageBytes bounds incoming JSON-RPC messages (4 MiB) instead of
// bufio.Scanner's 64 KiB default.
const MaxMessageBytes = 4 * 1024 * 1024

const shutdownWaitTimeout = 5 * time.Second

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
	runCtx, cancel := context.WithCancel(ctx)
	type lineMsg struct {
		data    []byte
		tooLong bool
		err     error
	}
	lines := make(chan lineMsg, 16)

	go func() {
		defer close(lines)
		reader := bufio.NewReaderSize(s.in, 64*1024)
		for {
			raw, tooLong, err := readLineLimited(reader, MaxMessageBytes)
			if tooLong {
				select {
				case lines <- lineMsg{tooLong: true}:
				case <-runCtx.Done():
					return
				}
				if err != nil {
					if !errors.Is(err, io.EOF) {
						select {
						case lines <- lineMsg{err: err}:
						case <-runCtx.Done():
						}
					}
					return
				}
				continue
			}
			if len(raw) > 0 {
				trimmed := bytes.TrimSpace(raw)
				if len(trimmed) > 0 {
					cp := make([]byte, len(trimmed))
					copy(cp, trimmed)
					select {
					case lines <- lineMsg{data: cp}:
					case <-runCtx.Done():
						return
					}
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) {
					select {
					case lines <- lineMsg{err: err}:
					case <-runCtx.Done():
					}
				}
				return
			}
		}
	}()

	const maxConcurrentToolCalls = 16
	sem := make(chan struct{}, maxConcurrentToolCalls)
	var wg sync.WaitGroup
	// LIFO: cancel() runs first on return (including stdin EOF), then we wait boundedly for workers.
	defer func() {
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(shutdownWaitTimeout):
		}
	}()
	defer cancel()

	for {
		select {
		case <-runCtx.Done():
			return nil
		case msg, ok := <-lines:
			if !ok {
				return nil
			}
			if msg.tooLong {
				_ = s.writeResponse(RPCResponse{
					JSONRPC: JSONRPCVersion,
					ID:      json.RawMessage("null"),
					Error: &RPCError{
						Code:    CodeInvalidRequest,
						Message: "message exceeds maximum size limit (4 MiB)",
					},
				})
				continue
			}
			if msg.err != nil {
				return msg.err
			}
			s.dispatchMessage(runCtx, msg.data, sem, &wg)
		}
	}
}

func readLineLimited(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !tooLong {
				if len(buf)+len(chunk) > maxBytes {
					tooLong = true
					buf = nil
				} else {
					buf = append(buf, chunk...)
				}
			}
			continue
		}
		if !tooLong {
			if len(buf)+len(chunk) > maxBytes {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		return buf, tooLong, err
	}
}

func (s *Server) dispatchMessage(ctx context.Context, raw []byte, sem chan struct{}, wg *sync.WaitGroup) {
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
				Tools:     &ToolsCapability{ListChanged: false},
				Prompts:   &PromptsCapability{ListChanged: false},
				Resources: &ResourcesCapability{Subscribe: false, ListChanged: false},
			},
			ServerInfo: ServerInfo{
				Name:    "swazz-mcp",
				Version: s.version,
			},
			Instructions: serverInstructions,
		}

	case "ping":
		resp.Result = map[string]any{}

	case "tools/list":
		resp.Result = ToolsListResult{
			Tools: s.tools.Definitions(),
		}

	case "prompts/list":
		resp.Result = PromptsListResult{
			Prompts: listPrompts(),
		}

	case "prompts/get":
		var params PromptGetParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			resp.Error = &RPCError{
				Code:    CodeInvalidParams,
				Message: "invalid prompts/get params: name is required",
			}
		} else if promptRes, rpcErr := getPrompt(params.Name, params.Arguments); rpcErr != nil {
			resp.Error = rpcErr
		} else {
			resp.Result = promptRes
		}

	case "resources/list":
		resp.Result = ResourcesListResult{
			Resources: listResources(),
		}

	case "resources/read":
		var params ResourceReadParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			resp.Error = &RPCError{
				Code:    CodeInvalidParams,
				Message: "invalid resources/read params: uri is required",
			}
		} else if readRes, rpcErr := readResource(params.URI); rpcErr != nil {
			resp.Error = rpcErr
		} else {
			resp.Result = readRes
		}

	case "tools/call":
		var params ToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			resp.Error = &RPCError{
				Code:    CodeInvalidParams,
				Message: "invalid tools/call params: name is required",
			}
		} else {
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(reqID json.RawMessage, toolParams ToolCallParams) {
					defer wg.Done()
					defer func() { <-sem }()
					callResp := RPCResponse{
						JSONRPC: JSONRPCVersion,
						ID:      reqID,
						Result:  s.tools.Call(ctx, toolParams.Name, toolParams.Arguments),
					}
					_ = s.writeResponse(callResp)
				}(req.ID, params)
				return
			case <-ctx.Done():
				return
			}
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
