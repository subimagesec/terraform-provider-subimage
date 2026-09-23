package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testSecret = "synthetic-client-secret"

func testRule(id string) CustomRule {
	return CustomRule{
		CustomRuleInput: CustomRuleInput{
			ID: id, Name: "Example", Description: "Synthetic rule",
			Facts:        []Fact{{ID: "fact", Name: "Example", Description: "Synthetic fact", Module: "AWS", CypherQuery: "MATCH (n:S3Bucket) RETURN n.id AS id", CypherVisualQuery: "MATCH (n:S3Bucket) RETURN n", AssetLabel: "S3Bucket", AssetIDField: "id"}},
			OutputFields: []OutputField{{Name: "id", Type: "string"}}, Tags: []string{}, References: []Reference{},
		},
		Version: 1, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
	}
}

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c, err := New(Config{BaseURL: server.URL, AuthURL: server.URL, ClientID: "test-client", ClientSecret: testSecret, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tokenResponse(w http.ResponseWriter, value string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": value, "token_type": "Bearer", "expires_in": 3600})
}

func TestAuthenticationAndConcurrentTokenReuse(t *testing.T) {
	var exchanges atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			exchanges.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			if r.Method != "POST" || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != "test-client" || r.Form.Get("client_secret") != testSecret {
				t.Error("incorrect client-credentials request")
			}
			tokenResponse(w, "test-token")
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("User-Agent") != "terraform-provider-subimage/test" {
			t.Error("missing bearer token or branded user agent")
		}
		if r.Method != "GET" || r.URL.Path != "/api/findings/custom-rule/example" {
			t.Error("incorrect custom-rule request")
		}
		_ = json.NewEncoder(w).Encode(testRule("example"))
	})
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := c.GetCustomRule(context.Background(), "example"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if exchanges.Load() != 1 {
		t.Fatalf("token exchanges = %d, want 1", exchanges.Load())
	}
}

func TestTokenRenewalUsesCurrentContext(t *testing.T) {
	var exchanges atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			tokenResponse(w, fmt.Sprintf("token-%d", exchanges.Add(1)))
			return
		}
		_ = json.NewEncoder(w).Encode(testRule("example"))
	})
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := c.GetCustomRule(ctx, "example"); err != nil {
		t.Fatal(err)
	}
	cancel()
	c.token.Expiry = time.Now().Add(-time.Minute)
	if _, err := c.GetCustomRule(context.Background(), "example"); err != nil {
		t.Fatal(err)
	}
	if exchanges.Load() != 2 {
		t.Fatalf("token exchanges = %d, want 2", exchanges.Load())
	}
}

func TestReadRefreshesRejectedTokenOnce(t *testing.T) {
	var exchanges atomic.Int32
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			tokenResponse(w, fmt.Sprintf("token-%d", exchanges.Add(1)))
			return
		}
		if r.Header.Get("Authorization") == "Bearer token-1" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(testRule("example"))
	})
	if _, err := c.GetCustomRule(context.Background(), "example"); err != nil {
		t.Fatal(err)
	}
	if exchanges.Load() != 2 {
		t.Fatalf("token exchanges = %d, want 2", exchanges.Load())
	}
}

func TestRetriesAreBoundedAndReadOnly(t *testing.T) {
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth2/token" {
					tokenResponse(w, "test-token")
					return
				}
				calls.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(503)
			})
			err := c.do(context.Background(), method, "/api/findings/custom-rule/example", nil, nil)
			var apiError *APIError
			if !errors.As(err, &apiError) || apiError.StatusCode != 503 {
				t.Fatalf("unexpected error: %v", err)
			}
			want := int32(1)
			if method == "GET" {
				want = 3
			}
			if calls.Load() != want {
				t.Fatalf("requests = %d, want %d", calls.Load(), want)
			}
		})
	}
}

func TestRetryAfterAndCancellation(t *testing.T) {
	for _, header := range []string{"120", "30"} {
		t.Run(header, func(t *testing.T) {
			called := make(chan struct{}, 1)
			var calls atomic.Int32
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth2/token" {
					tokenResponse(w, "test-token")
					return
				}
				calls.Add(1)
				w.Header().Set("Retry-After", header)
				w.WriteHeader(429)
				called <- struct{}{}
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if header == "30" {
				go func() { <-called; cancel() }()
			}
			_, err := c.GetCustomRule(ctx, "example")
			if header == "30" && !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want cancellation", err)
			}
			if header == "120" {
				var apiError *APIError
				if !errors.As(err, &apiError) || apiError.StatusCode != 429 {
					t.Fatalf("unexpected error: %v", err)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("retried before the server's requested delay")
			}
		})
	}
	future := time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)
	if delay := retryDelay(future, 0); delay < 8*time.Second || delay > 10*time.Second {
		t.Fatalf("HTTP-date Retry-After = %v", delay)
	}
}

func TestCredentialsNeverFollowRedirects(t *testing.T) {
	for _, redirectToken := range []bool{true, false} {
		t.Run(fmt.Sprint(redirectToken), func(t *testing.T) {
			var leaked atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
			defer target.Close()
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth2/token" && !redirectToken {
					tokenResponse(w, "test-token")
					return
				}
				http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			})
			if _, err := c.GetCustomRule(context.Background(), "example"); err == nil {
				t.Fatal("redirect accepted")
			}
			if leaked.Load() != 0 {
				t.Fatal("credentials sent to redirect target")
			}
		})
	}
}

func TestSafeDiagnosticsAndNotFound(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 409, 422, 429, 500} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth2/token" {
					tokenResponse(w, "test-token")
					return
				}
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(code)
				fmt.Fprint(w, testSecret)
			})
			_, err := c.GetCustomRule(context.Background(), "example")
			if err == nil || strings.Contains(err.Error(), testSecret) {
				t.Fatalf("unsafe or missing error: %v", err)
			}
			if IsNotFound(err) != (code == 404) {
				t.Fatalf("incorrect not-found classification: %v", err)
			}
		})
	}
	t.Run("oauth body", func(t *testing.T) {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":"invalid_client","error_description":%q}`, testSecret)
		})
		_, err := c.GetCustomRule(context.Background(), "example")
		if err == nil || strings.Contains(err.Error(), testSecret) {
			t.Fatalf("unsafe or missing OAuth error: %v", err)
		}
	})
}

func TestResponseValidationAndEscapedID(t *testing.T) {
	for _, body := range []string{`{"id":"wrong"}`, `{"id":` + testSecret, strings.Repeat("x", (8<<20)+1)} {
		c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/oauth2/token" {
				tokenResponse(w, "test-token")
				return
			}
			fmt.Fprint(w, body)
		})
		_, err := c.GetCustomRule(context.Background(), "example")
		if err == nil || strings.Contains(err.Error(), testSecret) {
			t.Fatalf("unsafe or missing response error: %v", err)
		}
	}
	id := "rule #?encoded%"
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			tokenResponse(w, "test-token")
			return
		}
		if r.RequestURI != "/api/findings/custom-rule/"+url.PathEscape(id) {
			t.Error("rule ID was not escaped as one path segment")
		}
		_ = json.NewEncoder(w).Encode(testRule(id))
	})
	if _, err := c.GetCustomRule(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestConfigurationValidation(t *testing.T) {
	for _, endpoint := range []string{"", "http://example.com", "https://user:secret@example.com", "https://example.com/api", "https://example.com/%2F", "https://example.com?secret=x", "https://example.com#x", "file:///tmp/token"} {
		_, err := New(Config{BaseURL: endpoint, AuthURL: DefaultAuthURL, ClientID: "test", ClientSecret: testSecret})
		if err == nil || strings.Contains(err.Error(), endpoint) && endpoint != "" {
			t.Errorf("unexpected URL validation result for %q: %v", endpoint, err)
		}
	}
	for _, id := range []string{"", " ", ".", "..", "a/b"} {
		if ValidateRuleID(id) == nil {
			t.Errorf("invalid rule ID accepted: %q", id)
		}
	}
}
