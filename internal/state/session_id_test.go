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

package state

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateSessionID(t *testing.T) {
	tests := []struct {
		id      string
		wantErr bool
	}{
		{id: "sess-12345678", wantErr: false},
		{id: "abcd_1234", wantErr: false},
		{id: strings.Repeat("a", 64), wantErr: false},
		{id: "short", wantErr: true},
		{id: strings.Repeat("a", 65), wantErr: true},
		{id: "../escape", wantErr: true},
		{id: "sess/12345678", wantErr: true},
		{id: "sess 12345678", wantErr: true},
		{id: "", wantErr: true},
	}
	for _, tc := range tests {
		err := ValidateSessionID(tc.id)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateSessionID(%q) err=%v, wantErr=%v", tc.id, err, tc.wantErr)
		}
		if tc.wantErr && !errors.Is(err, ErrInvalidSessionID) {
			t.Errorf("ValidateSessionID(%q) err=%v, want ErrInvalidSessionID", tc.id, err)
		}
	}
}
