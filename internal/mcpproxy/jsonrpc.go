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

package mcpproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

const maxJSONRPCDepth = 64

type jsonRPCHeader struct {
	ID        any             `json:"id,omitempty"`
	Method    string          `json:"method"`
	Params    json.RawMessage `json:"params,omitempty"`
	ParamsMap map[string]any  `json:"-"`
}

var (
	errStrictJSONSyntax = errors.New("invalid JSON-RPC payload")
	errStrictJSONKey    = errors.New("duplicate or case-colliding JSON-RPC key")
	errStrictJSONDepth  = errors.New("JSON nesting depth exceeded")
)

// parseSingleJSONRPCObject strictly parses a single JSON-RPC object body using
// a token-walking decoder that rejects duplicate keys, case-colliding keys,
// and non-canonical casing of JSON-RPC/MCP control keys at the envelope and
// params levels. It returns the parsed header and canonical re-marshaled JSON
// bytes so mcpproxy and case-sensitive upstream servers observe identical keys.
func parseSingleJSONRPCObject(raw []byte) (jsonRPCHeader, []byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return jsonRPCHeader{}, nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	val, err := parseStrictJSONValue(dec, 0, false, true)
	if err != nil {
		return jsonRPCHeader{}, nil, false
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return jsonRPCHeader{}, nil, false
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return jsonRPCHeader{}, nil, false
	}

	var hdr jsonRPCHeader
	if idVal, exists := obj["id"]; exists {
		hdr.ID = idVal
	}
	if methodVal, exists := obj["method"]; exists {
		m, ok := methodVal.(string)
		if !ok {
			return jsonRPCHeader{}, nil, false
		}
		hdr.Method = m
	}
	if paramsVal, exists := obj["params"]; exists && paramsVal != nil {
		if pm, ok := paramsVal.(map[string]any); ok {
			hdr.ParamsMap = pm
		}
		pRaw, err := json.Marshal(paramsVal)
		if err != nil {
			return jsonRPCHeader{}, nil, false
		}
		hdr.Params = pRaw
	}

	canonical, err := json.Marshal(obj)
	if err != nil {
		return jsonRPCHeader{}, nil, false
	}
	return hdr, canonical, true
}

// parseJSONNoDuplicateKeys parses a single JSON value while rejecting exact
// duplicate object keys at every nesting depth and trailing tokens, without
// imposing JSON-RPC request control-key casing rules on response payloads.
func parseJSONNoDuplicateKeys(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := parseStrictJSONValue(dec, 0, false, false)
	if err != nil {
		return nil, err
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, errStrictJSONSyntax
	}
	return val, nil
}

func parseStrictJSONValue(dec *json.Decoder, depth int, inParams, strictControlKeys bool) (any, error) {
	if depth > maxJSONRPCDepth {
		return nil, errStrictJSONDepth
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}

	switch delim {
	case '{':
		obj := make(map[string]any)
		seenExact := make(map[string]struct{})
		var seenFold map[string]struct{}
		checkFold := strictControlKeys && (depth == 0 || inParams)
		if checkFold {
			seenFold = make(map[string]struct{})
		}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errStrictJSONSyntax
			}
			if _, dup := seenExact[key]; dup {
				return nil, errStrictJSONKey
			}
			seenExact[key] = struct{}{}

			if checkFold {
				folded := strings.ToLower(key)
				if _, dup := seenFold[folded]; dup {
					return nil, errStrictJSONKey
				}
				seenFold[folded] = struct{}{}
				if depth == 0 && !isCanonicalEnvelopeKey(key, folded) {
					return nil, errStrictJSONKey
				}
				if inParams && !isCanonicalParamsKey(key, folded) {
					return nil, errStrictJSONKey
				}
			}

			childInParams := strictControlKeys && depth == 0 && key == "params"
			val, err := parseStrictJSONValue(dec, depth+1, childInParams, strictControlKeys)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return nil, errStrictJSONSyntax
		}
		return obj, nil

	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, err := parseStrictJSONValue(dec, depth+1, false, strictControlKeys)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return nil, errStrictJSONSyntax
		}
		return arr, nil

	default:
		return nil, errStrictJSONSyntax
	}
}

func isCanonicalEnvelopeKey(key, folded string) bool {
	switch folded {
	case "jsonrpc", "id", "method", "params":
		return key == folded
	default:
		return true
	}
}

func isCanonicalParamsKey(key, folded string) bool {
	switch folded {
	case "name", "arguments":
		return key == folded
	case "protocolversion":
		return key == "protocolVersion"
	default:
		return true
	}
}

// extractToolCallName strictly extracts the exact-case "name" field from a
// JSON-RPC tools/call params object, rejecting duplicate or case-colliding keys.
func extractToolCallName(params json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	val, err := parseStrictJSONValue(dec, 1, true, true)
	if err != nil {
		return "", false
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return "", false
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return "", false
	}
	rawName, ok := obj["name"].(string)
	if !ok {
		return "", false
	}
	name := strings.TrimSpace(rawName)
	return name, name != ""
}

func extractToolCallNameFromHeader(rpcReq jsonRPCHeader) (string, bool) {
	if rpcReq.ParamsMap != nil {
		rawName, ok := rpcReq.ParamsMap["name"].(string)
		if !ok {
			return "", false
		}
		name := strings.TrimSpace(rawName)
		return name, name != ""
	}
	return extractToolCallName(rpcReq.Params)
}

func writeProxyError(w http.ResponseWriter, isJSONRPC bool, rpcReq jsonRPCHeader, status int, msg string) {
	if !isJSONRPC {
		http.Error(w, msg, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if rpcReq.Method == "tools/call" {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpcReq.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": msg}},
				"isError": true,
			},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      rpcReq.ID,
		"error": map[string]any{
			"code":    -32001,
			"message": msg,
		},
	})
}
