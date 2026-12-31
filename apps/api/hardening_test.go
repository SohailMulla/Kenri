package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A handler that aborts on purpose uses http.ErrAbortHandler; net/http expects
// that panic to propagate, and turning it into a JSON 500 hides a deliberate
// abort behind an error the client should not receive.
func TestMiddlewareRepanicsAbortHandler(t *testing.T) {
	m := &Metrics{}
	handler := wrapWithMiddleware(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		}),
		nil, m, io.Discard, nil, false, nil,
	)

	defer func() {
		recovered := recover()
		if recovered != http.ErrAbortHandler {
			t.Fatalf("expected http.ErrAbortHandler to propagate, got %v", recovered)
		}
		if got := m.Panics.Load(); got != 0 {
			t.Fatalf("deliberate abort counted as a panic: %d", got)
		}
	}()

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v1/schemes", nil))
}

// A real panic still becomes a safe JSON 500 and is counted.
func TestMiddlewareRecoversRealPanics(t *testing.T) {
	m := &Metrics{}
	handler := wrapWithMiddleware(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("boom")
		}),
		nil, m, io.Discard, nil, false, nil,
	)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/schemes", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if got := m.Panics.Load(); got != 1 {
		t.Fatalf("expected the panic to be counted once, got %d", got)
	}
}

// In the last second of a window the reset value must not truncate to 0, and the
// 429 Retry-After header must agree with X-RateLimit-Reset.
func TestRateLimitResetCeilsAndRetryAfterMatches(t *testing.T) {
	rl := NewRateLimiterWithWindow(1, 1500*time.Millisecond)

	allowed, _, reset := rl.AllowWithInfo("203.0.113.9")
	if !allowed {
		t.Fatal("first request should be allowed")
	}
	if reset != 2 {
		t.Fatalf("expected the reset to round up to 2 seconds, got %d", reset)
	}

	allowed, _, reset = rl.AllowWithInfo("203.0.113.9")
	if allowed {
		t.Fatal("second request should be rate limited")
	}
	if reset != 2 {
		t.Fatalf("expected the 429 reset to round up to 2 seconds, got %d", reset)
	}

	handler := wrapWithMiddleware(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
		rl, &Metrics{}, io.Discard, nil, false, nil,
	)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/schemes", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
	if got, want := rec.Header().Get("Retry-After"), rec.Header().Get("X-RateLimit-Reset"); got != want {
		t.Fatalf("Retry-After %q disagrees with X-RateLimit-Reset %q", got, want)
	}
}

// A malformed worker timeout used to be ignored silently; startup now fails.
func TestWorkerConfigFromEnvRejectsBadTimeout(t *testing.T) {
	for _, raw := range []string{"nope", "0s", "-3s"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(workerTimeoutEnvVar, raw)
			if _, err := workerConfigFromEnv(); err == nil {
				t.Fatalf("expected %q to be rejected", raw)
			}
		})
	}

	t.Run("valid", func(t *testing.T) {
		t.Setenv(workerTimeoutEnvVar, "3s")
		cfg, err := workerConfigFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Timeout != 3*time.Second {
			t.Fatalf("expected 3s, got %v", cfg.Timeout)
		}
	})
}

// A scheme file that exists but cannot be read is a broken catalog, not a
// missing optional file.
func TestLoadCatalogSurfacesUnreadableScheme(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "in", "example", "broken", "0.1.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rulepack := `schema_version: 1
id: in.example.broken
version: 0.1.0
status: draft
jurisdiction: IN
authority: Example
effective:
  from: 2026-01-01
inputs: []
criteria: []
`
	if err := os.WriteFile(filepath.Join(dir, "rulepack.yaml"), []byte(rulepack), 0o644); err != nil {
		t.Fatal(err)
	}
	schemePath := filepath.Join(dir, "scheme.yaml")
	if err := os.WriteFile(schemePath, []byte("id: in.example.broken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(schemePath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(schemePath, 0o644) })

	if _, _, err := loadCatalogAndIndex(root); err == nil {
		t.Fatal("expected an unreadable scheme.yaml to fail the catalog load")
	}
}

// A second JSON value after the body used to be ignored.
func TestEndpointsRejectTrailingJSON(t *testing.T) {
	mux := NewMux("../../rulepacks")
	evaluate := `{"as_of":"2026-06-01","inputs":{"enrolled":true},"rulepack":{"schema_version":1,"id":"in.example.merit-scholarship","version":"0.2.0","status":"draft","jurisdiction":"IN","authority":"Example","effective":{"from":"2026-04-01"},"inputs":[],"criteria":[{"id":"enrolled","kind":"require","when":"enrolled","source":"notif","clause":"3(c)"}]}}`

	cases := map[string]string{
		"/v1/evaluate": evaluate,
		"/v1/screen":   `{"as_of":"2026-06-01","scheme_id":"in.example.merit-scholarship","version":"0.2.0","inputs":{}}`,
		"/v1/packets":  `{"scheme_id":"in.example.merit-scholarship","version":"0.2.0","as_of":"2026-12-10","consent":true,"inputs":{}}`,
	}
	for path, body := range cases {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body+`{"extra":true}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_json") {
				t.Fatalf("expected 400 invalid_json, got %d: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

// The API echoes X-Request-Id on every response, so a browser client must be
// allowed to send it.
func TestCORSPreflightAllowsRequestIDHeader(t *testing.T) {
	handler := WithCORS(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		[]string{"https://app.kenri.org"},
	)

	req := httptest.NewRequest(http.MethodOptions, "/v1/evaluate", nil)
	req.Header.Set("Origin", "https://app.kenri.org")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	allowed := rec.Header().Get("Access-Control-Allow-Headers")
	if !strings.Contains(allowed, "X-Request-Id") {
		t.Fatalf("Access-Control-Allow-Headers = %q, want it to include X-Request-Id", allowed)
	}
}
