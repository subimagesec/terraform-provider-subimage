package provider

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestAccFakeMatchesSubimageNotificationSettings sends the same requests to the fake
// and, with TF_ACC=1, to the tenant in the SUBIMAGE_ environment variables. Both have
// to give the answers in notificationSettingsContract. It turns every channel of the
// tenant off, and puts the tenant's own settings back at the end.
func TestAccFakeMatchesSubimageNotificationSettings(t *testing.T) {
	// The tenant is first, because the fake replaces its environment variables.
	if os.Getenv("TF_ACC") != "" {
		t.Run("tenant", checkNotificationSettingsContract)
	}
	t.Run("fake", func(t *testing.T) {
		setNotificationSettingsTenant(t, newNotificationSettingsAPI(t))
		checkNotificationSettingsContract(t)
	})
}

const (
	notificationSettingsRefusal = `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`
	notificationSettingsInvalid = `{"success": "boolean", "error": "string", "message": "string",
		"details": {"errors": [{"type": "string", "loc": "array", "msg": "string"}]}}`
)

// The requests run in this order. REVISION stands for the revision in the last answer.
// In the fields of an answer, a string is the JSON type of a value. A tenant can have
// Slack or email connected or not, so the test skips the reasons for that.
var notificationSettingsContract = []struct {
	name, request, body string
	status              int
	code, fields        string
}{
	{
		name:    "save without a channel",
		request: "PUT", body: `{"slack": {"enabled": false}, "email": {"enabled": false}}`,
		status: 422, code: "invalid_input", fields: notificationSettingsInvalid,
	},
	{
		name:    "save an unknown field",
		request: "PUT", body: `{"slack": {"enabled": false, "chanels": []}, "email": {"enabled": false}, "webhook": {"enabled": false}}`,
		status: 422, code: "invalid_input", fields: notificationSettingsInvalid,
	},
	{
		name:    "save an HTTP address",
		request: "PUT", body: `{"slack": {"enabled": false}, "email": {"enabled": false}, "webhook": {"enabled": false, "url": "http://example.com"}}`,
		status: 422, code: "invalid_input", fields: notificationSettingsInvalid,
	},
	{
		name:    "save too many hours",
		request: "PUT", body: `{"slack": {"enabled": false}, "email": {"enabled": false}, "webhook": {"enabled": false}, "stale_after_hours": 721}`,
		status: 422, code: "invalid_input", fields: notificationSettingsInvalid,
	},
	{
		name:    "save only what is required",
		request: "PUT", body: `{"slack": {"enabled": false}, "email": {"enabled": false}, "webhook": {"enabled": false}}`,
		status: 200,
		fields: `{"slack": {"enabled": "boolean", "channels": []}, "email": {"enabled": "boolean", "recipients": []},
			"webhook": {"enabled": "boolean", "url": "null", "signed": "boolean"}, "stale_after_hours": "number", "revision": "number"}`,
	},
	{
		name:    "save everything with the revision",
		request: "PUT", body: `{"slack": {"enabled": false, "channels": ["#example"]}, "email": {"enabled": false, "recipients": ["security@example.com"]},
			"webhook": {"enabled": false, "url": "https://example.com/hook"}, "stale_after_hours": 48, "expected_revision": REVISION}`,
		status: 200,
		fields: `{"slack": {"enabled": "boolean", "channels": ["string"]}, "email": {"enabled": "boolean", "recipients": ["string"]},
			"webhook": {"enabled": "boolean", "url": "string", "signed": "boolean"}, "stale_after_hours": "number", "revision": "number"}`,
	},
	{
		name:    "save with an old revision",
		request: "PUT", body: `{"slack": {"enabled": false}, "email": {"enabled": false}, "webhook": {"enabled": false}, "expected_revision": 1000000000}`,
		status: 409, code: "notification_settings_changed", fields: notificationSettingsRefusal,
	},
	{
		name:    "read what was saved",
		request: "GET",
		status:  200,
		fields: `{"slack": {"enabled": "boolean", "channels": ["string"]}, "email": {"enabled": "boolean", "recipients": ["string"]},
			"webhook": {"enabled": "boolean", "url": "string", "signed": "boolean"}, "stale_after_hours": "number", "revision": "number"}`,
	},
}

func checkNotificationSettingsContract(t *testing.T) {
	const at = " /api/notifications/settings"
	api := signInToSubimage(t)
	response, own := sendToSubimage(t, api, "GET"+at, "")
	if response.StatusCode != 200 {
		t.Fatalf("read the tenant's own settings: HTTP %d", response.StatusCode)
	}
	t.Cleanup(func() {
		var settings notificationSettingsBody
		if err := json.Unmarshal(own, &settings); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(settings)
		if response, _ := sendToSubimage(t, api, "PUT"+at, string(body)); response.StatusCode != 200 {
			t.Errorf("HTTP %d when the test put the tenant's own settings back. Check them in Subimage", response.StatusCode)
		}
	})

	revision := "0"
	for _, test := range notificationSettingsContract {
		response, body := sendToSubimage(t, api, test.request+at, strings.ReplaceAll(test.body, "REVISION", revision))
		contentType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
		if response.StatusCode != test.status || contentType != "application/json" {
			t.Errorf("%s: HTTP %d with %s, want HTTP %d with JSON", test.name, response.StatusCode, contentType, test.status)
			continue
		}
		var want any
		var got map[string]any
		if err := json.Unmarshal([]byte(test.fields), &want); err != nil {
			t.Fatalf("%s: the fields in the test: %s", test.name, err)
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("%s: the answer isn't JSON", test.name)
			continue
		}
		for _, channel := range []string{"slack", "email"} {
			if fields, ok := got[channel].(map[string]any); ok {
				delete(fields, "delivery_error")
				delete(fields, "workspace")
			}
		}
		for _, difference := range fieldDifferences("answer", want, any(got)) {
			t.Errorf("%s: %s", test.name, difference)
		}
		if test.code != "" && got["error"] != test.code {
			t.Errorf("%s: the error code is %v, want %s", test.name, got["error"], test.code)
		}
		if number, ok := got["revision"].(float64); ok {
			revision = fmt.Sprint(int(number))
		}
	}
}
