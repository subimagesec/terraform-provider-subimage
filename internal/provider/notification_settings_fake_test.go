package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// notificationSettingsAPI is a tenant that keeps its notification settings in memory.
// TestAccFakeMatchesSubimageNotificationSettings compares its answers with Subimage's.
type notificationSettingsAPI struct {
	*httptest.Server

	mu       sync.Mutex
	settings notificationSettingsBody
	revision int

	// missing answers as a tenant without the path, and old as one without revisions.
	missing, old bool
	// viewer answers as Subimage does to an API client without the admin role.
	viewer bool
	// onSave runs after a save, and returns whether it answered.
	onSave func(http.ResponseWriter) bool
}

type notificationSettingsBody struct {
	Slack struct {
		Enabled  *bool    `json:"enabled"`
		Channels []string `json:"channels"`
	} `json:"slack"`
	Email struct {
		Enabled    *bool    `json:"enabled"`
		Recipients []string `json:"recipients"`
	} `json:"email"`
	Webhook struct {
		Enabled *bool   `json:"enabled"`
		URL     *string `json:"url"`
	} `json:"webhook"`
	StaleAfterHours *int `json:"stale_after_hours"`
}

const noNotificationSettings = `{"slack":{"enabled":false,"channels":[]},"email":{"enabled":false,"recipients":[]},"webhook":{"enabled":false,"url":null},"stale_after_hours":24}`

func newNotificationSettingsAPI(t *testing.T) *notificationSettingsAPI {
	t.Helper()
	fake := &notificationSettingsAPI{}
	fake.save(noNotificationSettings)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		answerNotificationSettings(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/", http.NotFound)
	mux.HandleFunc("GET /api/notifications/settings", func(w http.ResponseWriter, _ *http.Request) { fake.answer(w) })
	mux.HandleFunc("PUT /api/notifications/settings", fake.update)
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.missing && strings.HasPrefix(r.URL.Path, "/api/notifications") {
			http.NotFound(w, r)
			return
		}
		if fake.viewer && strings.HasPrefix(r.URL.Path, "/api/notifications") {
			answerNotificationSettings(w, 403, map[string]any{"success": false, "error": "forbidden", "message": "Missing capability: read:notifications", "details": nil})
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(fake.Close)
	return fake
}

func setNotificationSettingsTenant(t *testing.T, fake *notificationSettingsAPI) {
	t.Helper()
	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "client_example")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
}

// save is what somebody else does in Subimage.
func (f *notificationSettingsAPI) save(settings string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings = notificationSettingsBody{}
	if err := json.Unmarshal([]byte(settings), &f.settings); err != nil {
		panic(err)
	}
	f.revision++
}

func (f *notificationSettingsAPI) held() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	text, _ := json.Marshal(f.settings)
	return string(text)
}

func (f *notificationSettingsAPI) update(w http.ResponseWriter, r *http.Request) {
	var body struct {
		notificationSettingsBody
		ExpectedRevision *int `json:"expected_revision"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	hours := 24
	body.StaleAfterHours = &hours
	err := decoder.Decode(&body)
	switch {
	case err != nil, body.Slack.Enabled == nil, body.Email.Enabled == nil, body.Webhook.Enabled == nil,
		body.StaleAfterHours == nil, *body.StaleAfterHours < 1, *body.StaleAfterHours > 720,
		body.Webhook.URL != nil && !strings.HasPrefix(*body.Webhook.URL, "https://"):
		refuseNotificationSettings(w, 422, "invalid_input", map[string]any{"errors": []any{
			map[string]any{"type": "invalid", "loc": []string{"body"}, "msg": "Input should be valid"},
		}})
		return
	case body.ExpectedRevision != nil && *body.ExpectedRevision != f.revision:
		refuseNotificationSettings(w, 409, "notification_settings_changed", nil)
		return
	}
	f.settings = body.notificationSettingsBody
	f.revision++
	if f.onSave == nil || !f.onSave(w) {
		f.answer(w)
	}
}

func (f *notificationSettingsAPI) answer(w http.ResponseWriter) {
	list := func(texts []string) []string { return append([]string{}, texts...) }
	answer := map[string]any{
		// This tenant has email, and Slack isn't connected.
		"slack":             map[string]any{"enabled": f.settings.Slack.Enabled, "channels": list(f.settings.Slack.Channels), "delivery_error": "Slack isn't connected", "workspace": nil},
		"email":             map[string]any{"enabled": f.settings.Email.Enabled, "recipients": list(f.settings.Email.Recipients), "delivery_error": nil},
		"webhook":           map[string]any{"enabled": f.settings.Webhook.Enabled, "url": f.settings.Webhook.URL, "signed": false},
		"stale_after_hours": f.settings.StaleAfterHours,
		"revision":          f.revision,
	}
	if f.old {
		delete(answer, "revision")
	}
	answerNotificationSettings(w, 200, answer)
}

func refuseNotificationSettings(w http.ResponseWriter, status int, code string, details any) {
	answerNotificationSettings(w, status, map[string]any{"success": false, "error": code, "message": "Refused", "details": details})
}

func answerNotificationSettings(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
