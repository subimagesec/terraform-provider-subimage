package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// SignInError means that no access token was issued, so the request that needed
// it was never sent.
type SignInError struct {
	message    string
	temporary  bool
	retryAfter time.Duration
}

func (e *SignInError) Error() string { return e.message }

// Temporary reports whether the same sign-in can succeed later.
func (e *SignInError) Temporary() bool { return e.temporary }

// tokens gets one access token at a time and shares it between requests. The
// sources in oauth2 do the same, but can't stop when the request that waits does.
type tokens struct {
	config clientcredentials.Config
	http   *http.Client
	turn   chan struct{}
	token  *oauth2.Token
}

func newTokens(httpClient *http.Client, tokenURL, clientID, clientSecret string) *tokens {
	return &tokens{
		config: clientcredentials.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			TokenURL:     tokenURL,
			AuthStyle:    oauth2.AuthStyleInParams,
		},
		http: httpClient,
		turn: make(chan struct{}, 1),
	}
}

func (t *tokens) get(ctx context.Context) (*oauth2.Token, error) {
	select {
	case t.turn <- struct{}{}:
		defer func() { <-t.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if t.token.Valid() {
		return t.token, nil
	}
	token, err := t.config.Token(context.WithValue(ctx, oauth2.HTTPClient, t.http))
	if err != nil {
		return nil, newSignInError(err)
	}
	t.token = token
	return token, nil
}

func newSignInError(err error) *SignInError {
	var refusal *oauth2.RetrieveError
	if !errors.As(err, &refusal) {
		return &SignInError{
			message:   fmt.Sprintf("can't get an access token: %s", err),
			temporary: isTemporary(err),
		}
	}
	// oauth2 puts the whole response body in its message, so it isn't repeated here.
	status := refusal.Response.StatusCode
	if isTemporaryStatus(status) {
		return &SignInError{
			message:    fmt.Sprintf("the sign-in service is unavailable (HTTP %d)", status),
			temporary:  true,
			retryAfter: parseRetryAfter(refusal.Response.Header.Get("Retry-After")),
		}
	}
	reason := fmt.Sprintf("HTTP %d", status)
	if refusal.ErrorCode != "" {
		reason += ", " + refusal.ErrorCode
	}
	return &SignInError{
		message: fmt.Sprintf("can't sign in (%s). Check the client ID and the client secret, and that the API client still exists", reason),
	}
}
