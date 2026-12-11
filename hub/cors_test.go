package hub

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCORSPreflightDoesNotRequireAuth(t *testing.T) {
	router := NewRouter(testApp())

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodOptions, "/ocpi/2.2.1/sender/sessions", nil)
	r.Header.Set("Origin", "https://example.com")
	r.Header.Set("Access-Control-Request-Method", "GET")
	r.Header.Set("Access-Control-Request-Headers", "authorization, x-custom")

	router.ServeHTTP(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight: got %d, want 204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Allow-Origin: got %q, want *", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") {
		t.Errorf("Allow-Headers must include Authorization, got %q", got)
	}
}

func TestCORSHeadersOnRegularAndErrorResponses(t *testing.T) {
	router := NewRouter(testApp())

	for _, tc := range []struct {
		name   string
		method string
		path   string
	}{
		{"ok", http.MethodGet, "/"},
		{"unauthorized", http.MethodGet, "/ocpi/2.2.1/sender/sessions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(tc.method, tc.path, nil)
			r.Header.Set("Origin", "https://example.com")

			router.ServeHTTP(w, r)

			if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
				t.Errorf("Allow-Origin: got %q, want *", got)
			}
		})
	}
}
