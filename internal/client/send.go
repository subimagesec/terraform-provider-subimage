package client

import (
	"bytes"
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

// Far more than a page of the largest items takes.
const longestBody = 64 << 20

// sender signs each request, repeats the ones that are safe to repeat, and turns
// every refusal into an error.
type sender struct {
	http      *http.Client
	host      string
	tokens    *tokens
	userAgent string
	backoff   backoff

	deprecations deprecations
}

func (s *sender) Do(request *http.Request) (*http.Response, error) {
	if request.URL.Host != s.host {
		return nil, errors.New("refused to send the access token to another address")
	}
	if request.Body != nil && request.GetBody == nil {
		return nil, errors.New("the request body can be read only once, so the request can't be repeated")
	}
	uncertain := false
	for attempt := 1; ; attempt++ {
		response, err := s.send(request)
		if err == nil {
			return response, nil
		}
		wait, retry := s.backoff.next(request, err, attempt)
		if uncertain {
			err = &afterUncertainTry{err}
		}
		uncertain = MayHaveApplied(err)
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
	token, err := s.tokens.get(original.Context())
	if err != nil {
		return nil, err
	}
	request := original.Clone(original.Context())
	if original.GetBody != nil {
		if request.Body, err = original.GetBody(); err != nil {
			return nil, err
		}
	}
	// With GetBody, HTTP/2 can repeat any request by itself, even one that isn't safe
	// to repeat.
	request.GetBody = nil
	token.SetAuthHeader(request)
	request.Header.Set("Accept", "application/json")
	if s.userAgent != "" {
		request.Header.Set("User-Agent", s.userAgent)
	}

	response, err := s.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	s.deprecations.note(response.Header)
	// The body is read here so that a connection lost halfway counts as a failed
	// request, and a create with a key is sent again instead of made twice.
	body, err := io.ReadAll(io.LimitReader(response.Body, longestBody+1))
	if err != nil {
		return nil, &url.Error{Op: "Read", URL: original.URL.String(), Err: err}
	}
	if len(body) > longestBody {
		return nil, errors.New("the endpoint's answer is too long. Check that it's your tenant's address")
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	// A 200 that isn't JSON comes from a web page or a proxy, not from the API.
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode >= 200 && response.StatusCode < 300 && mediaType == "application/json" {
		return response, nil
	}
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
