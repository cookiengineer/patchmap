package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const maxMessageSize = 64 << 20

// RPCError is an LSP response error.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Error implements error.
func (e *RPCError) Error() string {
	return fmt.Sprintf("lsp error %d: %s", e.Code, e.Message)
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type rpcResponse struct {
	result json.RawMessage
	err    *RPCError
	err2   error
}

// Client is a JSON-RPC 2.0 LSP client over a read/write transport.
type Client struct {
	rw     io.ReadWriteCloser
	reader *bufio.Reader
	writer sync.Mutex

	pendingMu sync.Mutex
	pending   map[int64]chan rpcResponse
	nextID    atomic.Int64

	closeOnce   sync.Once
	rwCloseOnce sync.Once
	done        chan struct{}
	errMu       sync.Mutex
	err         error

	capMu        sync.RWMutex
	capabilities ServerCapabilities
	serverInfo   *ServerInfo
	rootFolder   WorkspaceFolder

	logMu sync.Mutex
	log   io.Writer
}

// NewClient starts a client on an existing transport.
func NewClient(rw io.ReadWriteCloser) *Client {
	client := &Client{
		rw:      rw,
		reader:  bufio.NewReader(rw),
		pending: make(map[int64]chan rpcResponse),
		done:    make(chan struct{}),
	}
	go client.readLoop()
	return client
}

// SetLog sets a diagnostic log writer.
func (c *Client) SetLog(writer io.Writer) {
	c.logMu.Lock()
	c.log = writer
	c.logMu.Unlock()
}

// Capabilities returns the negotiated server capabilities.
func (c *Client) Capabilities() ServerCapabilities {
	c.capMu.RLock()
	defer c.capMu.RUnlock()
	return c.capabilities
}

// ServerInfo returns the server identification, if provided.
func (c *Client) ServerInfo() *ServerInfo {
	c.capMu.RLock()
	defer c.capMu.RUnlock()
	if c.serverInfo == nil {
		return nil
	}
	copy := *c.serverInfo
	return &copy
}

// Err returns the terminal transport error, if any.
func (c *Client) Err() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.err
}

// Close closes the transport and fails pending requests.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		c.failPending(errors.New("lsp client closed"))
	})
	c.rwCloseOnce.Do(func() {
		err = c.rw.Close()
	})
	return err
}

// Initialize performs the LSP handshake.
func (c *Client) Initialize(ctx context.Context, root string, initOptions json.RawMessage) (*InitializeResult, error) {
	rootURI, err := PathToURI(root)
	if err != nil {
		return nil, err
	}
	folder := WorkspaceFolder{URI: rootURI, Name: root}
	c.capMu.Lock()
	c.rootFolder = folder
	c.capMu.Unlock()

	capabilities := map[string]any{
		"workspace": map[string]any{
			"workspaceFolders": true,
			"configuration":    true,
		},
		"textDocument": map[string]any{
			"documentSymbol": map[string]any{
				"hierarchicalDocumentSymbolSupport": true,
			},
			"hover": map[string]any{
				"contentFormat": []string{"markdown", "plaintext"},
			},
			"references": map[string]any{},
			"definition": map[string]any{
				"linkSupport": true,
			},
			"implementation": map[string]any{},
			"callHierarchy":  map[string]any{},
			"typeHierarchy":  map[string]any{},
		},
	}
	params := InitializeParams{
		ClientInfo:            &ClientInfo{Name: "patchmap", Version: "0.1"},
		RootPath:              root,
		RootURI:               rootURI,
		Capabilities:          capabilities,
		InitializationOptions: initOptions,
		WorkspaceFolders:      []WorkspaceFolder{folder},
	}
	var result InitializeResult
	if err := c.Request(ctx, "initialize", params, &result); err != nil {
		return nil, err
	}
	c.capMu.Lock()
	c.capabilities = result.Capabilities
	c.serverInfo = result.ServerInfo
	c.capMu.Unlock()
	if err := c.Notify(ctx, "initialized", map[string]any{}); err != nil {
		return nil, err
	}
	return &result, nil
}

// Shutdown performs a graceful LSP shutdown and exit.
func (c *Client) Shutdown(ctx context.Context) error {
	var result any
	err := c.Request(ctx, "shutdown", nil, &result)
	notifyErr := c.Notify(context.Background(), "exit", nil)
	if err != nil {
		return err
	}
	return notifyErr
}

// Request sends a request and waits for its response.
func (c *Client) Request(ctx context.Context, method string, params any, result any) error {
	id := c.nextID.Add(1)
	response := make(chan rpcResponse, 1)
	c.pendingMu.Lock()
	c.pending[id] = response
	c.pendingMu.Unlock()

	message := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}
	if err := c.write(message); err != nil {
		c.removePending(id)
		return err
	}

	select {
	case <-ctx.Done():
		c.removePending(id)
		_ = c.Notify(context.Background(), "$/cancelRequest", map[string]any{"id": id})
		return ctx.Err()
	case <-c.done:
		c.removePending(id)
		if err := c.Err(); err != nil {
			return err
		}
		return errors.New("lsp client closed")
	case reply := <-response:
		if reply.err2 != nil {
			return reply.err2
		}
		if reply.err != nil {
			return reply.err
		}
		if result != nil && len(reply.result) > 0 && string(reply.result) != "null" {
			if err := json.Unmarshal(reply.result, result); err != nil {
				return fmt.Errorf("decode %s result: %w", method, err)
			}
		}
		return nil
	}
}

// Notify sends a notification.
func (c *Client) Notify(ctx context.Context, method string, params any) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	return c.write(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
}

// DidOpen opens a document on the server.
func (c *Client) DidOpen(ctx context.Context, path, languageID, text string) error {
	uri, err := PathToURI(path)
	if err != nil {
		return err
	}
	return c.Notify(ctx, "textDocument/didOpen", DidOpenParams{
		TextDocument: TextDocumentItem{
			URI:        uri,
			LanguageID: languageID,
			Version:    1,
			Text:       text,
		},
	})
}

// DidClose closes a document on the server.
func (c *Client) DidClose(ctx context.Context, path string) error {
	uri, err := PathToURI(path)
	if err != nil {
		return err
	}
	return c.Notify(ctx, "textDocument/didClose", DidCloseParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
	})
}

// DocumentSymbols requests hierarchical document symbols.
func (c *Client) DocumentSymbols(ctx context.Context, path string) ([]DocumentSymbol, error) {
	uri, err := PathToURI(path)
	if err != nil {
		return nil, err
	}
	var raw []json.RawMessage
	if err := c.Request(ctx, "textDocument/documentSymbol", map[string]any{
		"textDocument": TextDocumentIdentifier{URI: uri},
	}, &raw); err != nil {
		return nil, err
	}
	symbols := make([]DocumentSymbol, 0, len(raw))
	for _, item := range raw {
		var probe struct {
			Location *Location `json:"location"`
		}
		if err := json.Unmarshal(item, &probe); err != nil {
			continue
		}
		if probe.Location != nil {
			var info SymbolInformation
			if err := json.Unmarshal(item, &info); err != nil {
				continue
			}
			symbols = append(symbols, DocumentSymbol{
				Name:           info.Name,
				Detail:         info.ContainerName,
				Kind:           info.Kind,
				Tags:           info.Tags,
				Deprecated:     info.Deprecated,
				Range:          info.Location.Range,
				SelectionRange: info.Location.Range,
			})
			continue
		}
		var symbol DocumentSymbol
		if err := json.Unmarshal(item, &symbol); err == nil {
			symbols = append(symbols, symbol)
		}
	}
	return symbols, nil
}

// Hover requests hover information and returns its text form.
func (c *Client) Hover(ctx context.Context, path string, position Position) (string, *Range, error) {
	uri, err := PathToURI(path)
	if err != nil {
		return "", nil, err
	}
	var hover *Hover
	if err := c.Request(ctx, "textDocument/hover", map[string]any{
		"textDocument": TextDocumentIdentifier{URI: uri},
		"position":     position,
	}, &hover); err != nil {
		return "", nil, err
	}
	if hover == nil {
		return "", nil, nil
	}
	return hover.Text(), hover.Range, nil
}

// References requests references at a position.
func (c *Client) References(ctx context.Context, path string, position Position, includeDeclaration bool) ([]Location, error) {
	uri, err := PathToURI(path)
	if err != nil {
		return nil, err
	}
	var locations []Location
	if err := c.Request(ctx, "textDocument/references", ReferenceParams{
		TextDocument: TextDocumentIdentifier{URI: uri},
		Position:     position,
		Context:      ReferenceContext{IncludeDeclaration: includeDeclaration},
	}, &locations); err != nil {
		return nil, err
	}
	return locations, nil
}

// Definition requests definitions at a position.
func (c *Client) Definition(ctx context.Context, path string, position Position) ([]Location, error) {
	uri, err := PathToURI(path)
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if err := c.Request(ctx, "textDocument/definition", map[string]any{
		"textDocument": TextDocumentIdentifier{URI: uri},
		"position":     position,
	}, &raw); err != nil {
		return nil, err
	}
	return decodeLocations(raw)
}

// WorkspaceSymbols queries project-wide symbols.
func (c *Client) WorkspaceSymbols(ctx context.Context, query string) ([]SymbolInformation, error) {
	var symbols []SymbolInformation
	if err := c.Request(ctx, "workspace/symbol", WorkspaceSymbolParams{Query: query}, &symbols); err != nil {
		return nil, err
	}
	return symbols, nil
}

func decodeLocations(raw json.RawMessage) ([]Location, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var locations []Location
	if err := json.Unmarshal(raw, &locations); err == nil {
		return locations, nil
	}
	var single Location
	if err := json.Unmarshal(raw, &single); err == nil {
		return []Location{single}, nil
	}
	var links []struct {
		TargetURI   string `json:"targetUri"`
		TargetRange Range  `json:"targetRange"`
	}
	if err := json.Unmarshal(raw, &links); err == nil {
		locations = make([]Location, 0, len(links))
		for _, link := range links {
			locations = append(locations, Location{URI: link.TargetURI, Range: link.TargetRange})
		}
		return locations, nil
	}
	return nil, fmt.Errorf("unsupported location response")
}

func (c *Client) readLoop() {
	for {
		message, err := c.readMessage()
		if err != nil {
			c.fail(err)
			return
		}
		var envelope rpcEnvelope
		if err := json.Unmarshal(message, &envelope); err != nil {
			c.logf("invalid LSP message: %v", err)
			continue
		}
		if envelope.Method != "" {
			if len(envelope.ID) > 0 {
				c.handleServerRequest(envelope)
			}
			continue
		}
		if len(envelope.ID) == 0 {
			continue
		}
		id, err := parseID(envelope.ID)
		if err != nil {
			continue
		}
		c.pendingMu.Lock()
		response, ok := c.pending[id]
		if ok {
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
		if ok {
			response <- rpcResponse{result: envelope.Result, err: envelope.Error}
		}
	}
}

func (c *Client) readMessage() ([]byte, error) {
	length := -1
	for {
		line, err := c.reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(key), "content-length") {
			parsed, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return nil, err
			}
			length = parsed
		}
	}
	if length < 0 {
		return nil, errors.New("missing Content-Length header")
	}
	if length > maxMessageSize {
		return nil, fmt.Errorf("LSP message too large: %d", length)
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(c.reader, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *Client) write(message any) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	c.writer.Lock()
	defer c.writer.Unlock()
	if _, err := fmt.Fprintf(c.rw, "Content-Length: %d\r\n\r\n", len(data)); err != nil {
		return err
	}
	_, err = c.rw.Write(data)
	return err
}

func (c *Client) handleServerRequest(envelope rpcEnvelope) {
	var result any
	var rpcErr *RPCError
	switch envelope.Method {
	case "workspace/configuration":
		var params struct {
			Items []any `json:"items"`
		}
		_ = json.Unmarshal(envelope.Params, &params)
		values := make([]any, len(params.Items))
		result = values
	case "workspace/workspaceFolders":
		c.capMu.RLock()
		folder := c.rootFolder
		c.capMu.RUnlock()
		result = []WorkspaceFolder{folder}
	case "client/registerCapability", "client/unregisterCapability",
		"window/workDoneProgress/create", "window/showMessageRequest":
		result = nil
	default:
		rpcErr = &RPCError{Code: -32601, Message: "method not found: " + envelope.Method}
	}
	response := map[string]any{
		"jsonrpc": "2.0",
		"id":      envelope.ID,
	}
	if rpcErr != nil {
		response["error"] = rpcErr
	} else {
		response["result"] = result
	}
	if err := c.write(response); err != nil {
		c.logf("write server response: %v", err)
	}
}

func (c *Client) removePending(id int64) {
	c.pendingMu.Lock()
	delete(c.pending, id)
	c.pendingMu.Unlock()
}

func (c *Client) fail(err error) {
	c.errMu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.errMu.Unlock()
	c.closeOnce.Do(func() {
		close(c.done)
		c.failPending(err)
	})
	c.rwCloseOnce.Do(func() {
		_ = c.rw.Close()
	})
}

func (c *Client) failPending(err error) {
	c.pendingMu.Lock()
	pending := c.pending
	c.pending = make(map[int64]chan rpcResponse)
	c.pendingMu.Unlock()
	for _, response := range pending {
		response <- rpcResponse{err2: err}
	}
}

func (c *Client) logf(format string, args ...any) {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	if c.log != nil {
		_, _ = fmt.Fprintf(c.log, format+"\n", args...)
	}
}

func parseID(raw json.RawMessage) (int64, error) {
	var number int64
	if err := json.Unmarshal(raw, &number); err == nil {
		return number, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strconv.ParseInt(text, 10, 64)
	}
	return 0, fmt.Errorf("unsupported request id %s", raw)
}
