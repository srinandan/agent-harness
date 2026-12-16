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

package outputschema

import "testing"

func TestTrack2L08RejectExternalRefsCaseInsensitive(t *testing.T) {
	for _, key := range []string{"$ref", "$Ref", "$REF", "$dynamicRef", "$DynamicRef", "$DYNAMICREF"} {
		raw := []byte(`{"type":"object","properties":{"x":{"` + key + `":"https://evil.example/schema.json"}}}`)
		if _, err := Parse(raw, LoadOptions{Mode: ModeOptional}); err == nil {
			t.Fatalf("expected external %s to be rejected", key)
		}
	}
	local := []byte(`{"type":"object","$defs":{"s":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/s"}}}`)
	if _, err := Parse(local, LoadOptions{Mode: ModeOptional}); err != nil {
		t.Fatalf("expected local $ref allowed, got %v", err)
	}
}
