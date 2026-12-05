package gcpauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStaticTokenProviderAndHeaders(t *testing.T) {
	tp := StaticTokenProvider("test-token-123")
	tok, err := tp.AccessToken(context.Background())
	if err != nil || tok != "test-token-123" {
		t.Fatalf("AccessToken = (%q, %v), want test-token-123", tok, err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	ApplyAuthHeaders(req, tok, "my-project")
	if got := req.Header.Get("Authorization"); got != "Bearer test-token-123" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("x-goog-user-project"); got != "my-project" {
		t.Fatalf("x-goog-user-project = %q", got)
	}
}
