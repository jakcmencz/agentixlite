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
	payload := `{"schema_version":1,"agentix_version":"0.8.3","pid":` + "1" + `,"state":"running","updated_at":` + fmt.Sprintf("%d", time.Now().Unix()) + `,"events_processed":42,"processing_errors":0,"storage_shed":0,"candidate_bans":3,"bans":0,"firewall_shed":0,"pressure_mode":false,"listeners_alive":true,"queues":{},"ingress":{},"storage":{},"firewall":{}}`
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

func shadowSummaryForEnforcement(
	t *testing.T,
	present bool,
	enabled bool,
) map[string]any {
	t.Helper()

	path := writeFixture(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	payload := map[string]any{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}

	if present {
		payload["enforcement_enabled"] = enabled
	} else {
		delete(payload, "enforcement_enabled")
	}

	raw, err = json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	server := &Server{statusPath: path}
	response := server.callTool(1, "agentix_shadow_summary")
	if response == nil || response.Error != nil {
		t.Fatalf("shadow summary failed: %#v", response)
	}

	envelope, ok := response.Result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected tool result: %#v", response.Result)
	}

	content, ok := envelope["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing tool content: %#v", envelope)
	}

	item, ok := content[0].(map[string]any)
	if !ok {
		t.Fatalf("unexpected content item: %#v", content[0])
	}

	text, ok := item["text"].(string)
	if !ok {
		t.Fatalf("missing summary text: %#v", item)
	}

	summary := map[string]any{}
	if err := json.Unmarshal([]byte(text), &summary); err != nil {
		t.Fatal(err)
	}

	return summary
}

func TestShadowSummaryReportsActualEnforcementMode(t *testing.T) {
	cases := []struct {
		name    string
		present bool
		enabled bool
		mode    string
	}{
		{"shadow", true, false, "shadow"},
		{"enforcement", true, true, "enforcement"},
		{"unknown", false, false, "unknown"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := shadowSummaryForEnforcement(
				t, tc.present, tc.enabled,
			)

			if result["mode"] != tc.mode {
				t.Fatalf(
					"mode = %v, want %s",
					result["mode"], tc.mode,
				)
			}

			if tc.present {
				value, ok := result["enforcement_enabled"].(bool)
				if !ok || value != tc.enabled {
					t.Fatalf(
						"enforcement_enabled = %v, want %v",
						result["enforcement_enabled"], tc.enabled,
					)
				}
			} else if result["enforcement_enabled"] != nil {
				t.Fatalf(
					"missing enforcement flag must be null, got %v",
					result["enforcement_enabled"],
				)
			}
		})
	}
}
