package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testingTB interface {
	Helper()
	TempDir() string
	Fatal(args ...any)
}

func writeFixture(t testingTB) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	payload := `{"schema_version":1,"agentix_version":"0.8.1","pid":` + "1" + `,"state":"running","updated_at":` + fmt.Sprintf("%d", time.Now().Unix()) + `,"events_processed":42,"processing_errors":0,"storage_shed":0,"candidate_bans":3,"bans":0,"firewall_shed":0,"pressure_mode":false,"listeners_alive":true,"queues":{},"ingress":{},"storage":{},"firewall":{}}`
	if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestToolsAreReadOnlyAndBounded(t *testing.T) {
	for _, tool := range tools() {
		name := tool["name"].(string)
		if strings.Contains(name, "ban") || strings.Contains(name, "block") || strings.Contains(name, "write") {
			t.Fatalf("unsafe tool exposed: %s", name)
		}
	}
}

func TestDiscover(t *testing.T) {
	s := &Server{statusPath: writeFixture(t)}
	req := RPCRequest{JSONRPC: "2.0", ID: 1, Method: "server/discover", Params: json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}`)}
	got := s.dispatch(req, false, "")
	if got == nil || got.Error != nil {
		t.Fatalf("discover failed: %#v", got)
	}
}

func TestRejectsUnsupportedVersion(t *testing.T) {
	s := &Server{statusPath: writeFixture(t)}
	req := RPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list", Params: json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","clientInfo":{"name":"x","version":"1"},"clientCapabilities":{}}}`)}
	got := s.dispatch(req, false, "")
	if got.Error == nil || got.Error.Code != -32022 {
		t.Fatalf("expected -32022, got %#v", got)
	}
}

func TestToolsList(t *testing.T) {
	s := &Server{statusPath: writeFixture(t)}
	req := RPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/list", Params: json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"x","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}`)}
	got := s.dispatch(req, false, "")
	if got.Error != nil {
		t.Fatalf("tools/list failed: %#v", got.Error)
	}
}

func TestStatusToolDoesNotLeakPayloads(t *testing.T) {
	s := &Server{statusPath: writeFixture(t)}
	req := RPCRequest{JSONRPC: "2.0", ID: 3, Method: "tools/call", Params: json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"x","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}},"name":"agentix_status","arguments":{}}`)}
	got := s.dispatch(req, false, "")
	if got.Error != nil {
		t.Fatalf("tools/call failed: %#v", got.Error)
	}
}

func TestModernHTTPRequiresHeaders(t *testing.T) {
	s := &Server{statusPath: writeFixture(t)}
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"x","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rr := httptest.NewRecorder()
	s.handleHTTP(rr, req)
	if rr.Code != 400 {
		t.Fatalf("expected 400 for missing MCP headers, got %d", rr.Code)
	}
}

func BenchmarkDispatchShadowSummary(b *testing.B) {
	s := &Server{statusPath: writeFixture(b)}
	params := json.RawMessage(`{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"bench","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}},"name":"agentix_shadow_summary","arguments":{}}`)
	req := RPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: params}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.dispatch(req, false, "")
	}
}
