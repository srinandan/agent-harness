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

package hands

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

func TestBatch3AtomicWorkspaceWritesNeverInterleave(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	payloadA := bytes.Repeat([]byte("A"), 64*1024)
	payloadB := bytes.Repeat([]byte("B"), 64*1024)

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		data := payloadA
		if i%2 == 1 {
			data = payloadB
		}
		go func(buf []byte) {
			defer wg.Done()
			if err := exec.WriteFile(context.Background(), "sess-atomic-1", "shared/out.bin", buf); err != nil {
				t.Errorf("WriteFile failed: %v", err)
			}
		}(data)
	}
	wg.Wait()

	got, err := exec.ReadFile(context.Background(), "sess-atomic-1", "shared/out.bin")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payloadA) && !bytes.Equal(got, payloadB) {
		t.Fatalf("concurrent WriteFile produced mixed/corrupt content (len=%d)", len(got))
	}
}
