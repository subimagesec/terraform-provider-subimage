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

func newTokenSource(httpClient *http.Client, tokenURL, clientID, clientSecret string) oauth2.TokenSource {
	config := clientcredentials.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		TokenURL:     tokenURL,
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	// The source outlives the request that first needs it, so it can't use that
	// request's context.
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, httpClient)
	return config.TokenSource(ctx)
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
