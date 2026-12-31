package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Error is a refusal from the Subimage API.
type Error struct {
	StatusCode int
	// Code is the API's stable name for the error. It's empty when something other
	// than the API answered, such as a proxy.
	Code    string
	Message string
	Fields  []FieldError

	retryAfter time.Duration
}

// FieldError says what is wrong with one value in a request.
type FieldError struct {
	Path    []string
	Message string
}

func (e *Error) Error() string {
	var text strings.Builder
	fmt.Fprintf(&text, "%s (HTTP %d", e.Message, e.StatusCode)
	if e.Code != "" {
		fmt.Fprintf(&text, ", %s", e.Code)
	}
	text.WriteString(")")
	// The API names a capability, which nobody can find in Subimage's settings.
	if e.StatusCode == http.StatusForbidden && strings.HasPrefix(e.Message, "Missing capability") {
		text.WriteString("\nThe role of the API client doesn't allow this. To apply, the client needs the operator role for custom rules and destination routes, and the admin role for everything else. To plan, it needs the viewer role, or the operator role for destination routes, and the admin role for notification settings.")
	}
	if e.IsRetired() {
		text.WriteString("\nThis version of the provider is too old for your tenant. Upgrade the provider.")
	}
	for _, field := range e.Fields {
		fmt.Fprintf(&text, "\n- %s: %s", strings.Join(field.Path, "."), field.Message)
	}
	return text.String()
}

// IsRetired reports whether Subimage has removed the operation, which only a newer
// version of the provider can fix.
func (e *Error) IsRetired() bool { return e.Code == "endpoint_retired" }

// IsNotFound reports whether the API said that an item doesn't exist. A 404 without
// a code comes from a proxy, or from a version of Subimage that doesn't have the
// path. It doesn't count, because Terraform would then forget an item that exists.
func IsNotFound(err error) bool {
	var refusal *Error
	return errors.As(err, &refusal) && refusal.StatusCode == http.StatusNotFound && refusal.Code != ""
}

// afterUncertainTry is the error of the last try, when an earlier try of the same
// request may have worked.
type afterUncertainTry struct{ error }

func (e *afterUncertainTry) Unwrap() error { return e.error }

// MayHaveApplied reports whether Subimage can have made a change although the
// request for it failed. Say so in the error, so that nobody makes an item twice.
func MayHaveApplied(err error) bool {
	var earlier *afterUncertainTry
	if errors.As(err, &earlier) {
		return true
	}
	var signIn *SignInError
	if errors.As(err, &signIn) {
		return false
	}
	var refusal *Error
	if !errors.As(err, &refusal) {
		return true
	}
	switch refusal.Code {
	// An earlier try with the same key is still running, or stopped halfway.
	case "idempotency_key_in_use", "idempotency_item_missing":
		return true
	}
	return refusal.StatusCode >= http.StatusInternalServerError
}

// HasCode reports whether the API refused a request with this code.
func HasCode(err error, code string) bool {
	var refusal *Error
	return errors.As(err, &refusal) && refusal.Code == code
}

func newError(response *http.Response, body []byte) *Error {
	refusal := &Error{StatusCode: response.StatusCode, retryAfter: parseRetryAfter(response.Header.Get("Retry-After"))}

	// The API's other details are left out: they can name a tenant's real assets,
	// and Terraform prints errors in CI logs.
	var envelope struct {
		Success *bool  `json:"success"`
		Error   string `json:"error"`
		Message string `json:"message"`
		Details struct {
			Errors           []fieldError `json:"errors"`
			ValidationErrors []fieldError `json:"validation_errors"`
		} `json:"details"`
	}
	// Some errors give details in another shape. Unmarshal then reports an error, and
	// still fills in the code and the message.
	_ = json.Unmarshal(body, &envelope)
	// Gateways answer in JSON too. Only the API says "success": false.
	if envelope.Error == "" || envelope.Success == nil || *envelope.Success {
		refusal.Message = "The endpoint didn't answer as the Subimage API does. Check that it's your tenant's address"
		if response.StatusCode == http.StatusNotFound {
			refusal.Message += ". If it is, your tenant needs a newer version of Subimage"
		}
		return refusal
	}
	refusal.Code, refusal.Message = envelope.Error, envelope.Message
	for _, field := range append(envelope.Details.Errors, envelope.Details.ValidationErrors...) {
		path := make([]string, len(field.Loc))
		for i, part := range field.Loc {
			path[i] = fmt.Sprint(part)
		}
		refusal.Fields = append(refusal.Fields, FieldError{Path: path, Message: field.Msg})
	}
	return refusal
}

type fieldError struct {
	Loc []any  `json:"loc"`
	Msg string `json:"msg"`
}
