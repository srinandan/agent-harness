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

import "testing"

func TestLimitedBufferTruncation(t *testing.T) {
	lb := &limitedBuffer{limit: 5}
	_, _ = lb.Write([]byte("123456789"))
	_, _ = lb.Write([]byte("more"))
	if got := lb.String(); got != "12345\n...[truncated]" {
		t.Fatalf("limitedBuffer = %q, want truncated", got)
	}
}
