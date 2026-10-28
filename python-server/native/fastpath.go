package main

// Agentix native fast-path benchmark/validator.
// This binary deliberately does not enforce firewall policy. It validates
// bounded Agentix event JSON at native speed and emits canonical JSON lines.
// It is an optional measurement component in v0.8.0, not a replacement for
// the Python decision/storage plane.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

type Event struct {
	TS            float64 `json:"ts"`
	Source        string  `json:"source"`
	IP            string  `json:"ip"`
	Method        string  `json:"method,omitempty"`
	Path          string  `json:"path,omitempty"`
	Status        int     `json:"status,omitempty"`
	BytesIn       int     `json:"bytes_in,omitempty"`
	BodySHA256    string  `json:"body_sha256,omitempty"`
	UserAgentHash string  `json:"user_agent_hash,omitempty"`
	HintedPattern string  `json:"hinted_pattern,omitempty"`
}

var sources = map[string]bool{"honey_api": true, "honeypot_port": true, "ssh": true, "system_load": true}

func validate(e *Event) error {
	if !sources[e.Source] { return fmt.Errorf("unsupported source") }
	if _, err := netip.ParseAddr(e.IP); err != nil { return fmt.Errorf("invalid ip") }
	if e.TS <= 0 { return fmt.Errorf("invalid timestamp") }
	if len(e.Method) > 16 || len(e.Path) > 256 || len(e.HintedPattern) > 64 { return fmt.Errorf("field too long") }
	if e.Status < 0 || e.Status > 999 { return fmt.Errorf("invalid status") }
	if e.BytesIn < 0 || e.BytesIn > 1000000 { return fmt.Errorf("invalid bytes_in") }
	if len(e.BodySHA256) != 0 && len(e.BodySHA256) != 16 { return fmt.Errorf("invalid body hash") }
	if len(e.UserAgentHash) != 0 && len(e.UserAgentHash) != 12 { return fmt.Errorf("invalid user-agent hash") }
	return nil
}

func main() {
	s := bufio.NewScanner(os.Stdin)
	buf := make([]byte, 0, 8192)
	s.Buffer(buf, 8193)
	enc := json.NewEncoder(os.Stdout)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" { continue }
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": "invalid_json"})
			continue
		}
		if err := validate(&e); err != nil {
			_ = enc.Encode(map[string]any{"ok": false, "error": err.Error()})
			continue
		}
		_ = enc.Encode(map[string]any{"ok": true, "event": e})
	}
	if err := s.Err(); err != nil { os.Exit(1) }
}
