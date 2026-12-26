package client

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/oauth2"
)

type backoff struct {
	attempts int
	first    time.Duration
	longest  time.Duration
}

// The waits add up to at least 30 seconds, which is how long the API holds an
// Idempotency-Key after the server that was using it stops.
var defaultBackoff = backoff{attempts: 7, first: time.Second, longest: 30 * time.Second}

// A longer Retry-After ends the call, because sending the request sooner than the
// server asked can't work.
const longestRetryAfter = 2 * time.Minute

// sender signs each request, repeats the ones that are safe to repeat, and turns
// every refusal into an error.
type sender struct {
	http      *http.Client
	tokens    oauth2.TokenSource
	userAgent string
	backoff   backoff
}

func (s *sender) Do(request *http.Request) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		response, err := s.send(request)
		if err == nil {
			return response, nil
		}
		wait, retry := s.backoff.next(request, err, attempt)
		if !retry {
			return nil, err
		}
		select {
		case <-request.Context().Done():
			return nil, err
		case <-time.After(wait):
		}
	}
}

func (s *sender) send(original *http.Request) (*http.Response, error) {
	token, err := s.tokens.Token()
	if err != nil {
		return nil, newSignInError(err)
	}
	request := original.Clone(original.Context())
	if original.GetBody != nil {
		if request.Body, err = original.GetBody(); err != nil {
			return nil, err
		}
	}
	token.SetAuthHeader(request)
	request.Header.Set("Accept", "application/json")
	if s.userAgent != "" {
		request.Header.Set("User-Agent", s.userAgent)
	}

	response, err := s.http.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNoContent {
		return response, nil
	}
	// A 200 that isn't JSON comes from a web page or a proxy, not from the API.
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode >= 200 && response.StatusCode < 300 && mediaType == "application/json" {
		return response, nil
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return nil, newError(response, body)
}

func (b backoff) next(request *http.Request, err error, attempt int) (time.Duration, bool) {
	if attempt >= b.attempts || request.Context().Err() != nil {
		return 0, false
	}
	retry, retryAfter := false, time.Duration(0)
	var signIn *SignInError
	var refusal *Error
	switch {
	case errors.As(err, &signIn):
		retry, retryAfter = signIn.temporary, signIn.retryAfter
	case errors.As(err, &refusal):
		retryAfter = refusal.retryAfter
		switch {
		case wasNotApplied(refusal):
			retry = true
		case isTemporaryStatus(refusal.StatusCode):
			retry = isRepeatable(request)
		}
	default:
		retry = isTemporary(err) && isRepeatable(request)
	}
	if !retry || retryAfter > longestRetryAfter {
		return 0, false
	}
	wait := min(b.first<<(attempt-1), b.longest)
	// Terraform sends many requests at once. Without the random part, those that
	// fail together would all come back together.
	wait = wait/2 + rand.N(wait/2+1)
	return max(wait, retryAfter), true
}

// wasNotApplied reports whether the API refused the request before it changed
// anything, and will accept the same request later.
func wasNotApplied(refusal *Error) bool {
	switch refusal.Code {
	case "idempotency_key_in_use", "credential_secret_changing":
		return true
	}
	return refusal.StatusCode == http.StatusTooManyRequests
}

func isRepeatable(request *http.Request) bool {
	switch request.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	}
	return request.Header.Get("Idempotency-Key") != ""
}

func isTemporaryStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// isTemporary leaves out the network errors that a wrong address causes, so that
// a typo fails at once.
func isTemporary(err error) bool {
	var network *url.Error
	if !errors.As(err, &network) {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return false
	}
	var certificate *tls.CertificateVerificationError
	return !errors.As(err, &certificate) && !errors.Is(err, context.Canceled)
}

func parseRetryAfter(value string) time.Duration {
	if seconds, err := strconv.Atoi(value); err == nil {
		return max(0, time.Duration(seconds)*time.Second)
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(at))
	}
	return 0
}
