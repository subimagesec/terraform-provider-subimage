package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const testSecret = "a-secret-that-no-error-may-print"

// tenant is a Subimage tenant and its sign-in service. Each call to the API takes
// the next answer, and the last one repeats.
type tenant struct {
	*httptest.Server
	answers []http.HandlerFunc
	signIn  http.HandlerFunc

	mu      sync.Mutex
	calls   []call
	signIns int
}

type call struct {
	method, path, body string
	header             http.Header
}

func newTenant(t *testing.T, answers ...http.HandlerFunc) *tenant {
	t.Helper()
	tenant := &tenant{answers: answers, signIn: answer(200, `{"access_token":"token-1","token_type":"bearer","expires_in":3600}`)}
	tenant.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant.record(r)(w, r)
	}))
	t.Cleanup(tenant.Close)
	return tenant
}

func (s *tenant) record(r *http.Request) http.HandlerFunc {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path == "/oauth2/token" {
		s.signIns++
		return s.signIn
	}
	s.calls = append(s.calls, call{r.Method, r.URL.Path, string(body), r.Header.Clone()})
	return s.answers[min(len(s.calls), len(s.answers))-1]
}

// received returns the calls to the API so far, and the number of sign-ins.
func (s *tenant) received() ([]call, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls), s.signIns
}

func (s *tenant) client(t *testing.T) *Client {
	t.Helper()
	client, err := New(Config{
		Endpoint: s.URL, TokenURL: s.URL + "/oauth2/token",
		ClientID: "client", ClientSecret: testSecret, UserAgent: "test/1",
	})
	if err != nil {
		t.Fatal(err)
	}
	client.sender.backoff = backoff{attempts: 3, first: time.Millisecond, longest: time.Millisecond}
	return client
}

func answer(status int, body string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for i := 0; i < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func refuse(status int, code string, header ...string) http.HandlerFunc {
	return answer(status, fmt.Sprintf(`{"success":false,"error":%q,"message":"No.","details":null}`, code), header...)
}

// cutOff sends the status and half of the body.
func cutOff(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		answer(status, configuration[:20], "Content-Length", strconv.Itoa(len(configuration)))(w, r)
	}
}

// noRoute answers as Subimage does for a path that it doesn't have: in plain text,
// and not in the form of its other errors.
func noRoute(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }

// endless answers with a body that never stops.
func endless(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	for chunk := make([]byte, 1<<20); ; {
		if _, err := w.Write(chunk); err != nil {
			return
		}
	}
}

func disconnect(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

const configuration = `{"configuration_id":"c1","type_id":"example","enabled":true,"revision":1,"state":{},"bindings":[],"triggers":[],"readiness":{},"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}`

func get(c *Client) error {
	_, err := c.ConfigurationsGetConfigurationWithResponse(context.Background(), "c1")
	return err
}

func remove(c *Client) error {
	_, err := c.ConfigurationsDeleteConfigurationWithResponse(context.Background(), "c1", nil)
	return err
}

func patch(c *Client) error {
	_, err := c.ConfigurationsPatchConfigurationWithResponse(context.Background(), "c1", api.ConfigurationPatchRequest{})
	return err
}

func create(key *string) func(*Client) error {
	return func(c *Client) error {
		_, err := c.ConfigurationsCreateConfigurationWithResponse(context.Background(),
			&api.ConfigurationsCreateConfigurationParams{IdempotencyKey: key},
			api.ConfigurationCreateRequest{TypeId: "example"})
		return err
	}
}

func TestCallCarriesTheTokenAndNamesTheProvider(t *testing.T) {
	tenant := newTenant(t, answer(200, configuration))

	if err := get(tenant.client(t)); err != nil {
		t.Fatal(err)
	}

	calls, _ := tenant.received()
	if got := calls[0].header.Get("Authorization"); got != "Bearer token-1" {
		t.Errorf("Authorization = %q, want the token from the sign-in", got)
	}
	if got := calls[0].header.Get("User-Agent"); got != "test/1" {
		t.Errorf("User-Agent = %q, want test/1", got)
	}
}

func TestCallsShareOneSignIn(t *testing.T) {
	tenant := newTenant(t, answer(200, configuration))
	client := tenant.client(t)

	first, second := get(client), get(client)

	if first != nil || second != nil {
		t.Fatalf("errors = %v and %v, want none", first, second)
	}
	if _, signIns := tenant.received(); signIns != 1 {
		t.Errorf("signed in %d times, want once", signIns)
	}
}

func TestRetries(t *testing.T) {
	ok, created := answer(200, configuration), answer(201, configuration)
	key := NewIdempotencyKey()

	for name, test := range map[string]struct {
		do      func(*Client) error
		answers []http.HandlerFunc
		calls   int
		fails   bool
	}{
		"read after an outage":                    {get, []http.HandlerFunc{refuse(503, "error"), ok}, 2, false},
		"read after a lost connection":            {get, []http.HandlerFunc{disconnect, ok}, 2, false},
		"read that keeps failing":                 {get, []http.HandlerFunc{refuse(502, "error")}, 3, true},
		"read that the server broke on":           {get, []http.HandlerFunc{refuse(500, "internal_error")}, 1, true},
		"delete after an outage":                  {remove, []http.HandlerFunc{refuse(504, "error"), ok}, 2, false},
		"create with a key after an outage":       {create(key), []http.HandlerFunc{refuse(503, "error"), created}, 2, false},
		"create with a key, answer cut off":       {create(key), []http.HandlerFunc{cutOff(201), created}, 2, false},
		"create without a key, answer cut off":    {create(nil), []http.HandlerFunc{cutOff(201)}, 1, true},
		"create with a key that is in use":        {create(key), []http.HandlerFunc{refuse(409, "idempotency_key_in_use"), created}, 2, false},
		"create without a key after an outage":    {create(nil), []http.HandlerFunc{refuse(503, "error")}, 1, true},
		"create without a key, connection lost":   {create(nil), []http.HandlerFunc{disconnect}, 1, true},
		"create without a key after a rate limit": {create(nil), []http.HandlerFunc{refuse(429, "rate_limited"), created}, 2, false},
		"change after an outage":                  {patch, []http.HandlerFunc{refuse(503, "error")}, 1, true},
		"change while a secret is changing":       {patch, []http.HandlerFunc{refuse(409, "credential_secret_changing"), ok}, 2, false},
		"answer that never ends":                  {get, []http.HandlerFunc{endless}, 1, true},
		"change that conflicts":                   {patch, []http.HandlerFunc{refuse(409, "configuration_changed")}, 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			tenant := newTenant(t, test.answers...)

			err := test.do(tenant.client(t))

			if (err != nil) != test.fails {
				t.Errorf("error = %v, want one: %t", err, test.fails)
			}
			calls, _ := tenant.received()
			if len(calls) != test.calls {
				t.Errorf("sent %d requests, want %d", len(calls), test.calls)
			}
		})
	}
}

// A create that is repeated with another key or body would make a second item.
func TestARepeatedCreateIsTheSameRequest(t *testing.T) {
	tenant := newTenant(t, refuse(503, "error"), answer(201, configuration))
	key := "a-key-for-one-item"

	if err := create(&key)(tenant.client(t)); err != nil {
		t.Fatal(err)
	}

	calls, _ := tenant.received()
	for _, call := range calls {
		if got := call.header.Get("Idempotency-Key"); got != "a-key-for-one-item" {
			t.Errorf("Idempotency-Key = %q, want the same key each time", got)
		}
		if call.body != `{"type_id":"example"}` {
			t.Errorf("body = %s, want the whole body each time", call.body)
		}
	}
}

// The test client's own waits are a millisecond, so a longer wait comes from the
// server's answer.
func TestRetryWaitsAsLongAsTheServerAsks(t *testing.T) {
	for name, retryAfter := range map[string]string{
		"in seconds": "1",
		// A date has whole seconds, so this one is 1 to 2 seconds away.
		"as a date": time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tenant := newTenant(t, refuse(429, "rate_limited", "Retry-After", retryAfter), answer(200, configuration))
			start := time.Now()

			err := get(tenant.client(t))

			if waited := time.Since(start); err != nil || waited < 900*time.Millisecond {
				t.Errorf("error = %v after %s, want a success after about a second", err, waited)
			}
		})
	}
}

func TestRetryDoesNotWaitForAnHour(t *testing.T) {
	tenant := newTenant(t, refuse(429, "rate_limited", "Retry-After", "3600"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := tenant.client(t).ConfigurationsGetConfigurationWithResponse(ctx, "c1")

	if ctx.Err() != nil || !HasCode(err, "rate_limited") {
		t.Errorf("error = %v, want rate_limited at once", err)
	}
}

func TestInterruptEndsTheWaitBetweenTwoTries(t *testing.T) {
	tenant := newTenant(t, refuse(503, "error", "Retry-After", "60"))

	assertInterruptEndsACall(t, tenant.client(t))
}

func TestInterruptEndsASignIn(t *testing.T) {
	tenant := newTenant(t, answer(200, configuration))
	tenant.signIn = stall

	assertInterruptEndsACall(t, tenant.client(t))
}

func TestInterruptEndsTheWaitForAnotherCallsSignIn(t *testing.T) {
	tenant := newTenant(t, answer(200, configuration))
	started := make(chan struct{}, 1)
	tenant.signIn = func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		stall(w, r)
	}
	client := tenant.client(t)
	other, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() { _, _ = client.ConfigurationsGetConfigurationWithResponse(other, "c1") }()
	<-started

	assertInterruptEndsACall(t, client)
}

// stall never answers.
func stall(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// assertInterruptEndsACall interrupts a call after a moment, as Terraform does when
// somebody presses Ctrl+C.
func assertInterruptEndsACall(t *testing.T, client *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ended := make(chan error, 1)
	go func() {
		_, err := client.ConfigurationsGetConfigurationWithResponse(ctx, "c1")
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil {
			t.Error("the call succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Error("the call still waits after the interrupt")
	}
}

func TestTokenGoesOnlyToTheTenant(t *testing.T) {
	other := newTenant(t, answer(200, configuration))
	client := newTenant(t, answer(200, configuration)).client(t)
	toTheOther := func(_ context.Context, request *http.Request) error {
		request.URL.Host = strings.TrimPrefix(other.URL, "http://")
		return nil
	}

	_, err := client.ConfigurationsGetConfigurationWithResponse(context.Background(), "c1", toTheOther)

	if err == nil {
		t.Error("a request to another address was accepted")
	}
	if calls, _ := other.received(); len(calls) != 0 {
		t.Errorf("the other address received %v", calls)
	}
}

func TestSignInFailures(t *testing.T) {
	t.Run("wrong secret", func(t *testing.T) {
		tenant := newTenant(t, answer(200, configuration))
		tenant.signIn = answer(401, `{"error":"invalid_client","error_description":"no match for `+testSecret+`"}`)

		err := get(tenant.client(t))

		var signIn *SignInError
		if !errors.As(err, &signIn) || !strings.Contains(err.Error(), "invalid_client") {
			t.Errorf("error = %v, want a sign-in error that names invalid_client", err)
		}
		if strings.Contains(fmt.Sprintf("%v %+v", err, err), testSecret) {
			t.Errorf("the error repeats the service's answer: %v", err)
		}
		if calls, signIns := tenant.received(); signIns != 1 || len(calls) != 0 {
			t.Errorf("signed in %d times and sent %d requests, want 1 and 0", signIns, len(calls))
		}
	})

	t.Run("outage before a create without a key", func(t *testing.T) {
		tenant := newTenant(t, answer(201, configuration))
		working := tenant.signIn
		tenant.signIn = func(w http.ResponseWriter, r *http.Request) {
			if _, signIns := tenant.received(); signIns == 1 {
				answer(503, `{}`)(w, r)
				return
			}
			working(w, r)
		}

		if err := create(nil)(tenant.client(t)); err != nil {
			t.Errorf("the create was never sent, so it's safe to try again: %v", err)
		}
	})

	t.Run("404 isn't a missing item", func(t *testing.T) {
		tenant := newTenant(t, answer(200, configuration))
		tenant.signIn = answer(404, `{"error":"not_found"}`)

		if err := get(tenant.client(t)); err == nil || IsNotFound(err) {
			t.Errorf("error = %v, want one that isn't a missing item", err)
		}
	})
}

func TestErrorShowsWhatToFixAndNoTenantData(t *testing.T) {
	tenant := newTenant(t, answer(422, `{"success":false,"error":"invalid_input","message":"Request validation failed","details":{
		"errors":[{"type":"missing","loc":["body","clusters",0,"name"],"msg":"Field required"}],
		"sample_findings":["arn:aws:iam::123456789012:role/private"]}}`))

	err := patch(tenant.client(t))

	want := "Request validation failed (HTTP 422, invalid_input)\n- body.clusters.0.name: Field required"
	if err == nil || err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
	if printed := fmt.Sprintf("%+v", errors.Unwrap(err)) + fmt.Sprintf("%#v", err); strings.Contains(printed, "arn:aws") {
		t.Errorf("the error holds a tenant's data: %s", printed)
	}
}

func TestErrorNamesTheRoleThatAnAPIClientNeeds(t *testing.T) {
	tenant := newTenant(t, answer(403, `{"success":false,"error":"forbidden","message":"Missing capability: write:credentials","details":null}`))

	err := patch(tenant.client(t))

	if err == nil || !strings.Contains(err.Error(), "the operator role for custom rules, and the admin role for everything else") {
		t.Errorf("error = %q, want the roles", err)
	}
}

func TestErrorKeepsItsCodeWhenTheDetailsHaveAnotherShape(t *testing.T) {
	tenant := newTenant(t, answer(409, `{"details":{"errors":"text"},"success":false,"error":"outpost_in_use","message":"In use."}`))

	if err := remove(tenant.client(t)); !HasCode(err, "outpost_in_use") {
		t.Errorf("error = %v, want outpost_in_use", err)
	}
}

func TestSunsetOfADeprecatedOperationIsReportedOnce(t *testing.T) {
	const june, july = "Wed, 30 Jun 2027 23:59:59 GMT", "Sat, 31 Jul 2027 23:59:59 GMT"
	date := func(text string) time.Time {
		parsed, err := http.ParseTime(text)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	deprecated := func(sunset string) http.HandlerFunc {
		return answer(200, configuration, "Deprecation", "@1798761600", "Sunset", sunset)
	}
	for name, test := range map[string]struct {
		answers []http.HandlerFunc
		want    []time.Time
	}{
		"current operation":       {[]http.HandlerFunc{answer(200, configuration)}, nil},
		"deprecated operation":    {[]http.HandlerFunc{deprecated(june)}, []time.Time{date(june)}},
		"two dates":               {[]http.HandlerFunc{deprecated(july), deprecated(june)}, []time.Time{date(june), date(july)}},
		"no date":                 {[]http.HandlerFunc{answer(200, configuration, "Deprecation", "@1798761600")}, []time.Time{{}}},
		"refused by Subimage too": {[]http.HandlerFunc{refuse(404, "not_found", "Deprecation", "@1798761600", "Sunset", june)}, []time.Time{date(june)}},
	} {
		t.Run(name, func(t *testing.T) {
			client := newTenant(t, test.answers...).client(t)

			_, _ = get(client), get(client)

			if got := client.NewSunsets(); !slices.Equal(got, test.want) {
				t.Errorf("sunsets = %v, want %v", got, test.want)
			}
			_ = get(client)
			if again := client.NewSunsets(); len(again) != 0 {
				t.Errorf("sunsets = %v the second time, want none", again)
			}
		})
	}
}

func TestErrorForARetiredOperationAsksForAnUpgrade(t *testing.T) {
	tenant := newTenant(t, answer(410, `{"success":false,"error":"endpoint_retired","message":"GET /api/old was removed. Use GET /api/new instead.","details":{"replacement":"GET /api/new"}}`))

	err := get(tenant.client(t))

	want := "GET /api/old was removed. Use GET /api/new instead. (HTTP 410, endpoint_retired)\nThis version of the provider is too old for your tenant. Upgrade the provider."
	if err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestIsNotFound(t *testing.T) {
	webPage := func(status int) http.HandlerFunc {
		return answer(status, "<html></html>", "Content-Type", "text/html")
	}
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   bool
	}{
		"the API has no such item":  {refuse(404, "not_found"), true},
		"a proxy answers 404":       {webPage(404), false},
		"a gateway answers in JSON": {answer(404, `{"error":"route_not_found"}`), false},
		"a web page answers 200":    {webPage(200), false},
		"access is refused":         {refuse(403, "forbidden"), false},
	} {
		t.Run(name, func(t *testing.T) {
			err := get(newTenant(t, test.answer).client(t))
			if err == nil || IsNotFound(err) != test.want {
				t.Errorf("error = %v, want one where IsNotFound is %t", err, test.want)
			}
		})
	}
}

func TestHasList(t *testing.T) {
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   bool
		fails  bool
	}{
		"has it":              {answer(200, `{"items":[]}`), true, false},
		"is too old":          {noRoute, false, false},
		"reads it as an ID":   {refuse(404, "configuration_not_found"), false, false},
		"takes only creates":  {refuse(405, "error"), false, false},
		"no permission":       {refuse(403, "forbidden"), true, false},
		"wrong address":       {answer(502, "<html></html>", "Content-Type", "text/html"), false, true},
		"sign-in was revoked": {refuse(401, "unauthorized"), false, true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := newTenant(t, test.answer).client(t).HasList(context.Background(), "/api/configurations")
			if got != test.want || (err != nil) != test.fails {
				t.Errorf("HasList = %t, %v, want %t and an error: %t", got, err, test.want, test.fails)
			}
		})
	}
}

func TestHasItems(t *testing.T) {
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   bool
	}{
		"has them":      {refuse(404, "custom_rule_not_found"), true},
		"is too old":    {noRoute, false},
		"no permission": {refuse(403, "forbidden"), true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := newTenant(t, test.answer).client(t).HasItems(context.Background(), "/api/findings/custom-rules")
			if got != test.want || err != nil {
				t.Errorf("HasItems = %t, %v, want %t", got, err, test.want)
			}
		})
	}
}

func TestMayHaveApplied(t *testing.T) {
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   bool
	}{
		"refused":                     {refuse(422, "validation_error"), false},
		"no permission":               {refuse(403, "forbidden"), false},
		"failed on the server":        {refuse(500, "internal_error"), true},
		"no answer":                   {disconnect, true},
		"an earlier try still runs":   {refuse(409, "idempotency_key_in_use"), true},
		"an earlier try left nothing": {refuse(409, "idempotency_item_missing"), true},
	} {
		t.Run(name, func(t *testing.T) {
			err := create(NewIdempotencyKey())(newTenant(t, test.answer).client(t))
			if err == nil || MayHaveApplied(err) != test.want {
				t.Errorf("error = %v, want one where MayHaveApplied is %t", err, test.want)
			}
		})
	}
}

func TestFailedSignInAppliedNothing(t *testing.T) {
	tenant := newTenant(t)
	tenant.signIn = refuse(401, "invalid_client")

	err := create(NewIdempotencyKey())(tenant.client(t))

	if err == nil || MayHaveApplied(err) {
		t.Errorf("error = %v, want one where MayHaveApplied is false", err)
	}
}

func TestRateLimitAfterALostAnswerMayHaveApplied(t *testing.T) {
	tenant := newTenant(t, disconnect, refuse(429, "rate_limited"))

	err := create(NewIdempotencyKey())(tenant.client(t))

	if !HasCode(err, "rate_limited") || !MayHaveApplied(err) {
		t.Errorf("error = %v, want rate_limited where MayHaveApplied is true", err)
	}
}

func TestFailedSignInAfterALostAnswerMayHaveApplied(t *testing.T) {
	tenant := newTenant(t)
	// This access token has expired when it arrives, so each try signs in.
	tenant.signIn = answer(200, `{"access_token":"token-1","token_type":"bearer","expires_in":1}`)
	tenant.answers = []http.HandlerFunc{func(w http.ResponseWriter, r *http.Request) {
		tenant.mu.Lock()
		tenant.signIn = refuse(401, "invalid_client")
		tenant.mu.Unlock()
		disconnect(w, r)
	}}

	err := create(NewIdempotencyKey())(tenant.client(t))

	var signIn *SignInError
	if !errors.As(err, &signIn) || !MayHaveApplied(err) {
		t.Errorf("error = %v, want a failed sign-in where MayHaveApplied is true", err)
	}
}

func TestTokenDoesNotFollowARedirect(t *testing.T) {
	other := newTenant(t, answer(200, configuration))
	tenant := newTenant(t, answer(307, "", "Location", other.URL+"/api/configurations/c1"))

	if err := get(tenant.client(t)); err == nil {
		t.Error("a redirect was accepted")
	}
	if calls, _ := other.received(); len(calls) != 0 {
		t.Errorf("the other address received %v", calls)
	}
}

func TestEndpointHasOneSpelling(t *testing.T) {
	for endpoint, want := range map[string]string{
		"https://example.subimage.io":      "https://example.subimage.io",
		"https://Example.Subimage.io:443/": "https://example.subimage.io",
		"http://localhost:8000":            "http://localhost:8000",
		"http://localhost:80":              "http://localhost",
	} {
		client, err := New(Config{Endpoint: endpoint, ClientID: "id", ClientSecret: "secret"})
		if err != nil {
			t.Errorf("%q was refused: %v", endpoint, err)
			continue
		}
		if got := client.Endpoint(); got != want {
			t.Errorf("%q became %q, want %q", endpoint, got, want)
		}
	}
}

func TestNewRefusesBadSettings(t *testing.T) {
	for name, config := range map[string]Config{
		"no endpoint":               {ClientID: "id", ClientSecret: "secret"},
		"no client secret":          {Endpoint: "https://example.subimage.io", ClientID: "id"},
		"endpoint without TLS":      {Endpoint: "http://example.subimage.io", ClientID: "id", ClientSecret: "secret"},
		"endpoint without a scheme": {Endpoint: "example.subimage.io", ClientID: "id", ClientSecret: "secret"},
		"endpoint with a path":      {Endpoint: "https://example.subimage.io/api", ClientID: "id", ClientSecret: "secret"},
		"endpoint with a password":  {Endpoint: "https://user:pw@example.com", ClientID: "id", ClientSecret: "secret"},
		"endpoint with a query":     {Endpoint: "https://example.subimage.io?a=b", ClientID: "id", ClientSecret: "secret"},
		"endpoint like localhost":   {Endpoint: "http://localhost.example.com:8000/", ClientID: "id", ClientSecret: "secret"},
		"token address without TLS": {Endpoint: "https://example.subimage.io", ClientID: "id", ClientSecret: "secret", TokenURL: "http://example.com"},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestIdempotencyKeyIsLongEnoughForTheAPI(t *testing.T) {
	first, second := *NewIdempotencyKey(), *NewIdempotencyKey()
	if len(first) < 16 || first == second {
		t.Errorf("keys = %q and %q, want two different ones of at least 16 characters", first, second)
	}
}

func TestAllReadsPastShortPages(t *testing.T) {
	list := []int{1, 2, 3, 4, 5}
	var got []int
	for item, err := range All(func(_, offset int) (Page[int], error) {
		return Page[int]{Items: list[offset:min(offset+2, len(list))], Total: len(list)}, nil
	}) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, item)
	}
	if !slices.Equal(got, list) {
		t.Errorf("items = %v, want %v", got, list)
	}
}

func TestAllReportsAPageThatFails(t *testing.T) {
	failure := errors.New("page 2 failed")
	var last error
	items := 0
	for _, err := range All(func(_, offset int) (Page[int], error) {
		if offset > 0 {
			return Page[int]{}, failure
		}
		return Page[int]{Items: []int{1}, Total: 2}, nil
	}) {
		if last = err; err == nil {
			items++
		}
	}
	if items != 1 || !errors.Is(last, failure) {
		t.Errorf("read %d items and ended with %v, want 1 and the failure", items, last)
	}
}
