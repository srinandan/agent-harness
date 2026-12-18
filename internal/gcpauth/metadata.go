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

package gcpauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	defaultMetadataProjectBaseURL = "http://metadata.google.internal/computeMetadata/v1/project"
	defaultMetadataSAEmailURL     = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email"
	maxMetadataProjectBytes       = 256
)

// IsProjectNumber reports whether s is a non-empty string of ASCII digits.
func IsProjectNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type metadataProjectClient struct {
	baseURL    string
	httpClient *http.Client
}

// MetadataProjectNumber queries the GCE/Cloud Run metadata server for the
// numeric project ID. When expectedProjectID is non-empty and not already
// numeric, it verifies the metadata server's project-id matches before
// returning the numeric ID so a container targeting a different GCP project
// never adopts its host project's number.
func MetadataProjectNumber(ctx context.Context, expectedProjectID string) (string, error) {
	c := &metadataProjectClient{baseURL: defaultMetadataProjectBaseURL}
	return c.projectNumber(ctx, expectedProjectID)
}

func (c *metadataProjectClient) projectNumber(ctx context.Context, expectedProjectID string) (string, error) {
	expected := strings.TrimSpace(expectedProjectID)
	if IsProjectNumber(expected) {
		return expected, nil
	}
	baseURL := strings.TrimRight(c.baseURL, "/")
	if baseURL == "" {
		baseURL = defaultMetadataProjectBaseURL
	}
	client := c.httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	if expected != "" {
		projectID, err := fetchMetadataValue(ctx, client, baseURL+"/project-id", maxMetadataProjectBytes)
		if err != nil {
			return "", fmt.Errorf("gcpauth project number: read project-id: %w", err)
		}
		if projectID != expected {
			return "", fmt.Errorf("gcpauth project number: metadata project-id %q does not match configured project %q", projectID, expected)
		}
	}
	num, err := fetchMetadataValue(ctx, client, baseURL+"/numeric-project-id", maxMetadataProjectBytes)
	if err != nil {
		return "", fmt.Errorf("gcpauth project number: read numeric-project-id: %w", err)
	}
	if !IsProjectNumber(num) {
		return "", fmt.Errorf("gcpauth project number: metadata server returned non-numeric value %q", num)
	}
	return num, nil
}

// MetadataServiceAccountEmail queries the GCE/Cloud Run metadata server for the
// default runtime service account email.
func MetadataServiceAccountEmail(ctx context.Context) (string, error) {
	return fetchMetadataServiceAccountEmail(ctx, &http.Client{Timeout: 5 * time.Second}, defaultMetadataSAEmailURL)
}

func fetchMetadataServiceAccountEmail(ctx context.Context, client *http.Client, reqURL string) (string, error) {
	email, err := fetchMetadataValue(ctx, client, reqURL, maxMetadataProjectBytes)
	if err != nil {
		return "", fmt.Errorf("gcpauth service account email: %w", err)
	}
	if !IsServiceAccountEmail(email) {
		return "", fmt.Errorf("gcpauth service account email: metadata server returned invalid email")
	}
	return email, nil
}

func fetchMetadataValue(ctx context.Context, client *http.Client, reqURL string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")

	resp, err := client.Do(req) //nolint:gosec // G704: URL is rooted at the constant GCE metadata endpoint (or an httptest server in unit tests).
	if err != nil {
		return "", fmt.Errorf("metadata request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("read metadata response: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return "", fmt.Errorf("metadata response exceeds %d bytes", maxBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metadata server returned HTTP %d", resp.StatusCode)
	}
	return strings.TrimSpace(string(body)), nil
}
