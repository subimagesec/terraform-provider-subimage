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
func (c *Client) HasList(ctx context.Context, path string) (bool, error) {
	return c.has(ctx, path+"?limit=1", func(*Error) bool { return false })
}

// HasItems is HasList for items that have no list. It asks for an item that doesn't
// exist: Subimage answers with a code when it knows the path, and without one when
// it doesn't.
func (c *Client) HasItems(ctx context.Context, path string) (bool, error) {
	return c.has(ctx, path+"/terraform-version-check", func(refusal *Error) bool { return refusal.Code != "" })
}

func (c *Client) has(ctx context.Context, path string, known func(notFound *Error) bool) (bool, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+path, nil)
	if err != nil {
		return false, err
	}
	response, err := c.sender.Do(request)
	if err == nil {
		return true, response.Body.Close()
	}
	var refusal *Error
	if !errors.As(err, &refusal) {
		return false, err
	}
	switch {
	case refusal.StatusCode == http.StatusNotFound:
		return known(refusal), nil
	case refusal.Code == "":
		return false, err
	case refusal.StatusCode == http.StatusMethodNotAllowed:
		return false, nil
	// The path exists, and this API client can't read it. The request that needs the
	// permission reports that better.
	case refusal.StatusCode == http.StatusForbidden:
		return true, nil
	}
	return false, err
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
