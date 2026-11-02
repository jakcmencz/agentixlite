package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	protocolVersion = "2026-07-28"
	serverName      = "agentix-lite-sentinel"
	serverVersion   = "0.8.2"
)

type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type RPCResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type Meta struct {
	ProtocolVersion string `json:"io.modelcontextprotocol/protocolVersion"`
	ClientInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"io.modelcontextprotocol/clientInfo"`
	ClientCapabilities map[string]any `json:"io.modelcontextprotocol/clientCapabilities"`
}

type Params struct {
	Meta      *Meta          `json:"_meta,omitempty"`
	Name      string         `json:"name,omitempty"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type Status struct {
	SchemaVersion      int            `json:"schema_version"`
	AgentixVersion     string         `json:"agentix_version"`
	EnforcementEnabled *bool          `json:"enforcement_enabled"`
	PID                int            `json:"pid"`
	State              string         `json:"state"`
	StartedAt          float64        `json:"started_at"`
	UpdatedAt          float64        `json:"updated_at"`
	EventsProcessed    int64          `json:"events_processed"`
	LoadHighEvents     int64          `json:"load_high_events"`
	ProcessingErrors   int64          `json:"processing_errors"`
	StorageShed        int64          `json:"storage_shed"`
	CandidateBans      int64          `json:"candidate_bans"`
	Bans               int64          `json:"bans"`
	FirewallShed       int64          `json:"firewall_shed"`
	PressureMode       bool           `json:"pressure_mode"`
	Storage            map[string]any `json:"storage"`
	Firewall           map[string]any `json:"firewall"`
	Ingress            map[string]any `json:"ingress"`
	Queues             map[string]any `json:"queues"`
	ListenersAlive     bool           `json:"listeners_alive"`
	ListenerError      any            `json:"listener_error"`
}

type Server struct {
	statusPath string
	mu         sync.Mutex
}

func main() {
	statusPath := getenv("AGENTIX_STATUS_PATH", "/run/agentix/status.json")
	mode := getenv("AGENTIX_MCP_TRANSPORT", "stdio")
	srv := &Server{statusPath: statusPath}

	switch mode {
	case "stdio":
		if err := srv.serveStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "agentix-mcp:", err)
			os.Exit(1)
		}
	case "http":
		addr := getenv("AGENTIX_MCP_ADDR", "127.0.0.1:8765")
		mux := http.NewServeMux()
		mux.HandleFunc("/mcp", srv.handleHTTP)
		mux.HandleFunc("/health", srv.handleHealth)
		server := &http.Server{
			Addr:              addr,
			Handler:           securityHeaders(mux),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "agentix-mcp:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "AGENTIX_MCP_TRANSPORT must be stdio or http")
		os.Exit(2)
	}
}

func (s *Server) serveStdio(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	enc := json.NewEncoder(w)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req RPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if err := enc.Encode(RPCResponse{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "Parse error"}}); err != nil {
				return err
			}
			continue
		}
		resp := s.dispatch(req, false, "")
		if resp == nil { // notification
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > 256*1024 {
		writeHTTPError(w, http.StatusRequestEntityTooLarge, nil, -32600, "Request too large", nil)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256*1024))
	if err != nil {
		writeHTTPError(w, http.StatusBadRequest, nil, -32700, "Parse error", nil)
		return
	}
	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeHTTPError(w, http.StatusBadRequest, nil, -32700, "Parse error", nil)
		return
	}
	if r.Header.Get("Content-Type") == "" || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
		return
	}
	params, paramsErr := decodeParams(req.Params)
	if paramsErr != nil {
		writeHTTPError(w, http.StatusBadRequest, req.ID, -32602, "Invalid params", nil)
		return
	}
	if params.Meta != nil {
		got := r.Header.Get("MCP-Protocol-Version")
		if got == "" {
			writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
		if got != params.Meta.ProtocolVersion {
			if got != protocolVersion {
				writeHTTPError(w, http.StatusBadRequest, req.ID, -32022, "UnsupportedProtocolVersion", map[string]any{"supported": []string{protocolVersion}, "requested": got})
				return
			}
			writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
		if r.Header.Get("Mcp-Method") == "" {
			writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
	}
	if got := r.Header.Get("Mcp-Method"); got != "" && got != req.Method {
		writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
		return
	}
	if params.Meta != nil && req.Method == "tools/call" {
		nameHeader := r.Header.Get("Mcp-Name")
		if nameHeader == "" || nameHeader != params.Name {
			writeHTTPError(w, http.StatusBadRequest, req.ID, -32020, "HeaderMismatch", nil)
			return
		}
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") == false || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") == false {
		writeHTTPError(w, http.StatusNotAcceptable, req.ID, -32020, "HeaderMismatch", nil)
		return
	}
	resp := s.dispatch(req, true, r.Header.Get("Mcp-Name"))
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if resp.Error != nil && resp.Error.Code == -32022 {
		status = http.StatusBadRequest
	}
	if resp.Error != nil && resp.Error.Code == -32601 {
		status = http.StatusNotFound
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	st, err := s.readStatus()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"agentix":"unknown"}` + "\n"))
		return
	}
	ok := st.State == "running" && processAlive(st.PID) && time.Since(time.Unix(0, int64(st.UpdatedAt*1e9))) < 30*time.Second
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "state": st.State, "pid_alive": processAlive(st.PID)})
}

func (s *Server) dispatch(req RPCRequest, httpMode bool, _ string) *RPCResponse {
	if req.JSONRPC != "2.0" || req.Method == "" {
		return responseError(req.ID, -32600, "Invalid Request", nil)
	}
	if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}
	params, err := decodeParams(req.Params)
	if err != nil {
		return responseError(req.ID, -32602, "Invalid params", nil)
	}

	modern := params.Meta != nil
	if modern {
		if params.Meta.ProtocolVersion != protocolVersion {
			return responseError(req.ID, -32022, "UnsupportedProtocolVersion", map[string]any{"supported": []string{protocolVersion}, "requested": params.Meta.ProtocolVersion})
		}
		if params.Meta.ClientInfo.Name == "" || params.Meta.ClientInfo.Version == "" || params.Meta.ClientCapabilities == nil {
			return responseError(req.ID, -32602, "Invalid params", nil)
		}
		// HTTP transport headers are validated before dispatch.
	}

	switch req.Method {
	case "server/discover":
		return response(req.ID, map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{protocolVersion},
			"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
			"_meta":             map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": serverName, "version": serverVersion}},
			"instructions":      "Read-only Agentix host security telemetry. No tool changes firewall state or exposes raw payloads, source code, secrets, or per-request bodies.",
			"ttlMs":             30000,
			"cacheScope":        "private",
		})
	case "tools/list":
		return response(req.ID, map[string]any{"resultType": "complete", "tools": tools()})
	case "tools/call":
		if params.Name == "" {
			return responseError(req.ID, -32602, "Invalid params", nil)
		}
		return s.callTool(req.ID, params.Name)
	case "ping":
		// Kept for legacy clients. Modern MCP does not require it as a liveness primitive.
		return response(req.ID, map[string]any{})
	case "initialize":
		// Compatibility with pre-2026 clients. The server remains stateless and read-only.
		return response(req.ID, map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
		})
	default:
		return responseError(req.ID, -32601, "Method not found", nil)
	}
}

func decodeParams(raw json.RawMessage) (Params, error) {
	if len(raw) == 0 {
		return Params{}, nil
	}
	var p Params
	if err := json.Unmarshal(raw, &p); err != nil {
		return Params{}, err
	}
	return p, nil
}

func tools() []map[string]any {
	empty := map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
	return []map[string]any{
		{"name": "agentix_status", "title": "Agentix Status", "description": "Return a sanitized snapshot of the running Agentix daemon. No IP addresses, payloads, source code, or secrets are returned.", "inputSchema": empty},
		{"name": "agentix_health", "title": "Agentix Health", "description": "Check whether the Agentix daemon is alive and updating its runtime status.", "inputSchema": empty},
		{"name": "agentix_shadow_summary", "title": "Shadow Summary", "description": "Return bounded operational counters useful to an AI agent observing Agentix in Shadow Mode.", "inputSchema": empty},
	}
}

func (s *Server) callTool(id any, name string) *RPCResponse {
	st, err := s.readStatus()
	if err != nil {
		return toolError(id, "Agentix runtime status unavailable")
	}
	switch name {
	case "agentix_status":
		return toolJSON(id, map[string]any{
			"state": st.State, "agentix_version": st.AgentixVersion, "pid": st.PID,
			"enforcement_enabled": st.EnforcementEnabled,
			"events_processed":    st.EventsProcessed, "processing_errors": st.ProcessingErrors,
			"storage_shed": st.StorageShed, "candidate_bans": st.CandidateBans, "bans": st.Bans,
			"firewall_shed": st.FirewallShed, "pressure_mode": st.PressureMode,
			"listeners_alive": st.ListenersAlive, "listener_error": st.ListenerError,
			"queues": st.Queues, "ingress": st.Ingress, "storage": st.Storage, "firewall": st.Firewall,
		})
	case "agentix_health":
		alive := processAlive(st.PID)
		fresh := time.Since(time.Unix(0, int64(st.UpdatedAt*1e9))) < 30*time.Second
		return toolJSON(id, map[string]any{"ok": st.State == "running" && alive && fresh, "state": st.State, "pid_alive": alive, "status_fresh": fresh})
	case "agentix_shadow_summary":
		mode := "unknown"
		if st.EnforcementEnabled != nil {
			if *st.EnforcementEnabled {
				mode = "enforcement"
			} else {
				mode = "shadow"
			}
		}
		return toolJSON(id, map[string]any{
			"mode":                mode,
			"enforcement_enabled": st.EnforcementEnabled,
			"events_processed":    st.EventsProcessed, "candidate_bans": st.CandidateBans,
			"bans": st.Bans, "processing_errors": st.ProcessingErrors,
			"storage_shed": st.StorageShed, "firewall_shed": st.FirewallShed,
			"pressure_mode": st.PressureMode, "listeners_alive": st.ListenersAlive,
		})
	default:
		return responseError(id, -32601, "Unknown tool", nil)
	}
}

func (s *Server) readStatus() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.statusPath)
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return Status{}, err
	}
	if st.PID <= 0 {
		return Status{}, errors.New("invalid status pid")
	}
	return st, nil
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func response(id any, result any) *RPCResponse {
	return &RPCResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func responseError(id any, code int, message string, data any) *RPCResponse {
	return &RPCResponse{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: code, Message: message, Data: data}}
}

func toolJSON(id any, value any) *RPCResponse {
	b, _ := json.Marshal(value)
	return response(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": string(b)}}})
}

func toolError(id any, msg string) *RPCResponse {
	return response(id, map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": msg}}})
}

func writeHTTPError(w http.ResponseWriter, status int, id any, code int, message string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(responseError(id, code, message, data))
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
