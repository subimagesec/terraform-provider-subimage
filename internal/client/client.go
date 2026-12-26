// Package client calls the Subimage REST API.
package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// DefaultTokenURL is where a Subimage API client exchanges its secret for an
// access token.
const DefaultTokenURL = "https://auth.subimage.io/oauth2/token"

// Verifying a credential calls its provider while the request waits.
const requestTimeout = 2 * time.Minute

type Config struct {
	// Endpoint is the tenant's address, such as https://example.subimage.io.
	Endpoint     string
	ClientID     string
	ClientSecret string
	// TokenURL defaults to DefaultTokenURL.
	TokenURL  string
	UserAgent string
}

// Client calls one tenant. Every call returns an *Error when the API refuses it,
// so a nil error means that the response holds a JSON body.
type Client struct {
	*api.ClientWithResponses
	sender   *sender
	endpoint string
}

func New(config Config) (*Client, error) {
	endpoint, err := parseAddress(config.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("the endpoint %w", err)
	}
	if endpoint.Path != "" {
		return nil, errors.New("the endpoint can't have a path. Use the address of your tenant, such as https://example.subimage.io")
	}
	if config.TokenURL == "" {
		config.TokenURL = DefaultTokenURL
	}
	tokenURL, err := parseAddress(config.TokenURL)
	if err != nil {
		return nil, fmt.Errorf("the token URL %w", err)
	}
	if config.ClientID == "" || config.ClientSecret == "" {
		return nil, errors.New("a client ID and a client secret are required")
	}

	httpClient := &http.Client{
		Timeout: requestTimeout,
		// A redirect would send the access token to an address that nobody configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	sender := &sender{
		http:      httpClient,
		host:      endpoint.Host,
		tokens:    newTokens(httpClient, tokenURL.String(), config.ClientID, config.ClientSecret),
		userAgent: config.UserAgent,
		backoff:   defaultBackoff,
	}
	generated, err := api.NewClientWithResponses(endpoint.String(), api.WithHTTPClient(sender))
	if err != nil {
		return nil, err
	}
	return &Client{ClientWithResponses: generated, sender: sender, endpoint: endpoint.String()}, nil
}

// Endpoint returns the tenant's address in one spelling, so that two of them can
// be compared.
func (c *Client) Endpoint() string { return c.endpoint }

// HasList reports whether this tenant's version of Subimage has the list at path.
// An API without the list also answers 404 for each of its items, which would
// otherwise look as if somebody had deleted them all.
func (c *Client) HasList(ctx context.Context, path string) (bool, error) {
	status, err := c.probe(ctx, path+"?limit=1")
	return err == nil && status != http.StatusNotFound && status != http.StatusMethodNotAllowed, err
}

// HasPath reports whether this tenant's version of Subimage has any operation at
// path. Use it for items that have no list: the API then answers 405, and an API
// without the path answers 404.
func (c *Client) HasPath(ctx context.Context, path string) (bool, error) {
	status, err := c.probe(ctx, path)
	return err == nil && status != http.StatusNotFound, err
}

// probe reads path, and returns the API's status when it says whether path exists.
func (c *Client) probe(ctx context.Context, path string) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+path, nil)
	if err != nil {
		return 0, err
	}
	response, err := c.sender.Do(request)
	if err == nil {
		return response.StatusCode, response.Body.Close()
	}
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code == "" {
		return 0, err
	}
	switch refusal.StatusCode {
	// After a 403, the path exists, and this API client can't read it. The request
	// that needs the permission reports that better.
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusForbidden:
		return refusal.StatusCode, nil
	}
	return 0, err
}

// NewIdempotencyKey returns a value for the Idempotency-Key header. Use a new one
// for each item: a create that carries a key is safe to send again.
func NewIdempotencyKey() *string {
	key := rand.Text()
	return &key
}

func parseAddress(raw string) (*url.URL, error) {
	address, err := url.Parse(strings.TrimRight(raw, "/"))
	// The value itself stays out of the message, because it can hold a password.
	if err != nil || address.Host == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return nil, errors.New("isn't a valid address. Use a form such as https://example.subimage.io")
	}
	address.Scheme, address.Host = strings.ToLower(address.Scheme), strings.ToLower(address.Host)
	if address.Scheme != "https" && !(address.Scheme == "http" && isLoopback(address.Hostname())) {
		return nil, errors.New("must start with https://")
	}
	defaultPort := map[string]string{"https": ":443", "http": ":80"}[address.Scheme]
	address.Host = strings.TrimSuffix(address.Host, defaultPort)
	return address, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}
