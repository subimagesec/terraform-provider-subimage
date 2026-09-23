package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const DefaultAuthURL = "https://auth.subimage.io"

type Config struct {
	BaseURL      string
	AuthURL      string
	ClientID     string
	ClientSecret string
	Version      string
}

type Client struct {
	baseURL   string
	userAgent string
	http      *http.Client
	oauth     clientcredentials.Config
	mu        sync.Mutex
	token     *oauth2.Token
}

func New(config Config) (*Client, error) {
	baseURL, err := origin(config.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("base_url: %w", err)
	}
	authURL, err := origin(config.AuthURL)
	if err != nil {
		return nil, fmt.Errorf("auth_url: %w", err)
	}
	if strings.TrimSpace(config.ClientID) == "" || config.ClientSecret == "" {
		return nil, errors.New("client_id and client_secret must be configured")
	}
	return &Client{
		baseURL:   baseURL,
		userAgent: "terraform-provider-subimage/" + config.Version,
		http: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		oauth: clientcredentials.Config{
			ClientID: config.ClientID, ClientSecret: config.ClientSecret,
			TokenURL: authURL + "/oauth2/token", AuthStyle: oauth2.AuthStyleInParams,
		},
	}, nil
}

func origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("use an HTTPS origin without credentials, path, query, or fragment (for example https://example.subimage.io)")
	}
	loopback := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return "", errors.New("HTTPS is required; HTTP is allowed only on loopback for local development")
	}
	return strings.TrimSuffix(u.String(), "/"), nil
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if c.token.Valid() {
		return c.token.AccessToken, nil
	}
	// Each exchange uses the current operation's context, not Configure's expired context.
	token, err := c.oauth.Token(context.WithValue(ctx, oauth2.HTTPClient, c.http))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		var response *oauth2.RetrieveError
		if errors.As(err, &response) && response.Response != nil {
			return "", fmt.Errorf("M2M token exchange failed (HTTP %d); check the credentials and auth_url", response.Response.StatusCode)
		}
		return "", errors.New("M2M token exchange failed; check auth_url and network connectivity")
	}
	if !strings.EqualFold(token.Type(), "Bearer") || !token.Valid() {
		return "", errors.New("M2M endpoint returned an invalid bearer token")
	}
	c.token = token
	return token.AccessToken, nil
}

func (c *Client) invalidateToken(value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != nil && c.token.AccessToken == value {
		c.token = nil
	}
}

type APIError struct {
	StatusCode int
}

func (e *APIError) Error() string {
	hint := "check the tenant URL and API availability"
	switch e.StatusCode {
	case http.StatusUnauthorized:
		hint = "check the M2M credentials and auth_url"
	case http.StatusForbidden:
		hint = "check the application's tenant and role; custom-rule writes require operator or admin"
	case http.StatusNotFound:
		hint = "the custom rule was not found"
	case http.StatusConflict:
		hint = "the rule ID already exists; import the existing custom rule or choose a different ID"
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		hint = "check the rule ID, Cypher queries, output-field aliases, and asset anchor against the API contract"
	case http.StatusTooManyRequests:
		hint = "the API is rate limiting requests; try again later"
	}
	return fmt.Sprintf("SubImage API returned HTTP %d: %s", e.StatusCode, hint)
}

func IsNotFound(err error) bool {
	var apiError *APIError
	return errors.As(err, &apiError) && apiError.StatusCode == http.StatusNotFound
}

func (c *Client) do(ctx context.Context, method, path string, input, output any) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return errors.New("could not encode the SubImage request")
		}
	}
	attempts := 1
	if method == http.MethodGet {
		attempts = 3
	}
	refreshed := false
	for attempt := 0; attempt < attempts; attempt++ {
		token, err := c.accessToken(ctx)
		if err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
		if err != nil {
			return errors.New("could not construct the SubImage request")
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("User-Agent", c.userAgent)
		request.Header.Set("Accept", "application/json")
		if input != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := c.http.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("SubImage request failed; check network connectivity and TLS configuration")
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return decode(response, output)
		}
		response.Body.Close()
		apiError := &APIError{StatusCode: response.StatusCode}
		if response.StatusCode == http.StatusUnauthorized {
			c.invalidateToken(token)
			if !refreshed && attempt+1 < attempts {
				refreshed = true
				continue
			}
		}
		if attempt+1 == attempts || !retryable(response.StatusCode) {
			return apiError
		}
		delay := retryDelay(response.Header.Get("Retry-After"), attempt)
		if delay > 30*time.Second {
			return apiError
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return errors.New("SubImage read retry limit exceeded")
}

func decode(response *http.Response, output any) error {
	defer response.Body.Close()
	if output == nil {
		return nil
	}
	const maxResponse = 8 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(body) > maxResponse {
		return errors.New("could not read the SubImage response within the 8 MiB limit")
	}
	if err := json.Unmarshal(body, output); err != nil {
		return errors.New("SubImage returned an invalid JSON response")
	}
	return nil
}

func retryable(status int) bool {
	return status == 429 || status == 500 || status == 502 || status == 503 || status == 504
}

func retryDelay(value string, attempt int) time.Duration {
	if seconds, err := strconv.ParseInt(value, 10, 32); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(date))
	}
	return time.Duration(1<<attempt) * 200 * time.Millisecond
}
