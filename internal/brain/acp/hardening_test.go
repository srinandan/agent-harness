// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package acp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestClientDrainsOversizedStderrWithoutDeadlock(t *testing.T) {
	// Emit a 128 KiB single line to stderr (exceeds bufio.Scanner's 64 KiB token
	// cap), then write a valid JSON-RPC initialize response on stdout and exit.
	script := `
python3 -c '
import json, sys
sys.stderr.write("E" * (128 * 1024) + "\n")
sys.stderr.flush()
line = sys.stdin.readline()
req = json.loads(line)
resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"protocolVersion": 1, "authMethods": []}}
sys.stdout.write(json.dumps(resp) + "\n")
sys.stdout.flush()
'
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", script},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed after oversized stderr line: %v", err)
	}
}

func TestClientKillsSubprocessOnOversizedStdoutFrame(t *testing.T) {
	// Emit a >4 MiB single line to stdout and then sleep forever; readLoop must
	// kill the process group before cmd.Wait() instead of deadlocking.
	script := `
python3 -c '
import sys, time
sys.stdout.write("A" * (5 * 1024 * 1024) + "\n")
sys.stdout.flush()
time.sleep(60)
'
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", script},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	select {
	case <-client.done:
	case <-time.After(4 * time.Second):
		t.Fatal("readLoop deadlocked on oversized stdout frame")
	}

	err = client.subprocessErr()
	if err == nil || !strings.Contains(err.Error(), "acp stdout read") {
		t.Fatalf("subprocessErr = %v, want acp stdout read error", err)
	}
}
