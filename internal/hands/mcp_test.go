package hands

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMCPServerAuthAndTools(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	srv, err := StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer failed: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	})

	url, headers := srv.EndpointForSession("sess_mcp_test_01")
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Missing bearer token must return 401.
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unauth request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
	}

	// Helper for authorized JSON-RPC calls.
	call := func(body map[string]any) rpcResponse {
		t.Helper()
		b, _ := json.Marshal(body)
		r, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatalf("rpc call failed: %v", err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("rpc status = %d, want 200", res.StatusCode)
		}
		var out rpcResponse
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("decode rpc response: %v", err)
		}
		return out
	}

	// 2. initialize and tools/list.
	initResp := call(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	listResp := call(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}

	// 3. sandbox_write_file -> sandbox_read_file -> sandbox_exec.
	writeResp := call(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_write_file",
			"arguments": map[string]any{"path": "data.txt", "content": "tokyo-22C"},
		},
	})
	if writeResp.Error != nil {
		t.Fatalf("write error: %+v", writeResp.Error)
	}

	readResp := call(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_read_file",
			"arguments": map[string]any{"path": "data.txt"},
		},
	})
	if readResp.Error != nil {
		t.Fatalf("read error: %+v", readResp.Error)
	}
	rawRead, _ := json.Marshal(readResp.Result)
	if !strings.Contains(string(rawRead), "tokyo-22C") {
		t.Fatalf("read result missing written content: %s", string(rawRead))
	}

	execResp := call(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_exec",
			"arguments": map[string]any{"command": []string{"cat", "data.txt"}, "timeout_seconds": 5},
		},
	})
	rawExec, _ := json.Marshal(execResp.Result)
	if !strings.Contains(string(rawExec), "tokyo-22C") {
		t.Fatalf("exec result missing output: %s", string(rawExec))
	}

	// 4. Path escape via MCP tool returns isError=true.
	escapeResp := call(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{
			"name":      "sandbox_read_file",
			"arguments": map[string]any{"path": "../../etc/passwd"},
		},
	})
	rawEscape, _ := json.Marshal(escapeResp.Result)
	if !strings.Contains(string(rawEscape), `"isError":true`) {
		t.Fatalf("expected isError=true for path escape, got %s", string(rawEscape))
	}

	// 5. Unknown method, unknown tool, invalid tool params, invalid session_id, malformed JSON.
	if resp := call(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "unknown/method"}); resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("expected -32601 for unknown method, got %+v", resp)
	}
	if resp := call(map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": map[string]any{"name": "nope"}}); resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unknown tool, got %+v", resp)
	}
	if resp := call(map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{"name": "sandbox_exec", "arguments": map[string]any{}}}); !strings.Contains(mustMarshal(resp.Result), `"isError":true`) {
		t.Fatalf("expected isError=true for empty command, got %+v", resp)
	}

	badSessURL, _ := srv.EndpointForSession("bad")
	badReq, _ := http.NewRequest(http.MethodPost, badSessURL, strings.NewReader(`{}`))
	for k, v := range headers {
		badReq.Header.Set(k, v)
	}
	badRes, err := client.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badRes.Body.Close()
	if badRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid session_id status = %d, want 400", badRes.StatusCode)
	}

	badJSONReq, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(`{bad-json`))
	for k, v := range headers {
		badJSONReq.Header.Set(k, v)
	}
	badJSONRes, err := client.Do(badJSONReq)
	if err != nil {
		t.Fatal(err)
	}
	var parseErr rpcResponse
	_ = json.NewDecoder(badJSONRes.Body).Decode(&parseErr)
	_ = badJSONRes.Body.Close()
	if parseErr.Error == nil || parseErr.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error, got %+v", parseErr)
	}
}

func mustMarshal(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
