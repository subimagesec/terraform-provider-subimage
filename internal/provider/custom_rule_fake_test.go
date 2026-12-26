package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// customRuleAPI is a tenant that keeps custom rules in memory.
// TestAccFakeMatchesSubimageCustomRules compares its answers with Subimage's.
type customRuleAPI struct {
	*httptest.Server

	mu      sync.Mutex
	rules   map[string]api.CustomRuleRequest
	creates int

	// builtIn says for each built-in rule whether it's on. The API finds only the
	// rules that are on, and refuses the IDs of all of them for a custom rule.
	builtIn map[string]bool
	// old answers as a version of Subimage without this API.
	old bool
	// onCreate runs before a create is handled, and returns whether it answered.
	onCreate func(http.ResponseWriter, api.CustomRuleRequest) bool
	// onUpdate does the same for an update.
	onUpdate func(http.ResponseWriter, api.CustomRuleRequest) bool
}

func newCustomRuleAPI(t *testing.T) *customRuleAPI {
	t.Helper()
	fake := &customRuleAPI{
		rules:   map[string]api.CustomRuleRequest{},
		builtIn: map[string]bool{"container_image_not_found": true, "mfa-missing": false},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		answerCustomRule(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/", http.NotFound)
	mux.HandleFunc("POST /api/findings/custom-rules", fake.create)
	mux.HandleFunc("GET /api/findings/custom-rules/{id}", fake.read)
	mux.HandleFunc("PUT /api/findings/custom-rules/{id}", fake.update)
	mux.HandleFunc("DELETE /api/findings/custom-rules/{id}", fake.delete)
	mux.HandleFunc("GET /api/findings/details/{id}", fake.details)
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.old && strings.HasPrefix(r.URL.Path, "/api/findings/custom-rules") {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(fake.Close)
	return fake
}

func setCustomRuleTenant(t *testing.T, fake *customRuleAPI) {
	t.Helper()
	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "client_example")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
}

// rule returns a rule that the tenant holds.
func (f *customRuleAPI) rule(id string) (api.CustomRuleRequest, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule, found := f.rules[id]
	return rule, found
}

// save, rename, retag, and remove are what somebody else does to a rule.
func (f *customRuleAPI) save(rule api.CustomRuleRequest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules[rule.Id] = rule
}

func (f *customRuleAPI) rename(id, name string) {
	rule, _ := f.rule(id)
	rule.Name = name
	f.save(rule)
}

func (f *customRuleAPI) retag(id string, tags ...string) {
	rule, _ := f.rule(id)
	rule.Tags = &tags
	f.save(rule)
}

func (f *customRuleAPI) remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rules, id)
}

func (f *customRuleAPI) create(w http.ResponseWriter, r *http.Request) {
	f.creates++
	rule, ok := readCustomRule(w, r)
	if !ok || f.onCreate != nil && f.onCreate(w, rule) {
		return
	}
	if _, builtIn := f.builtIn[rule.Id]; builtIn {
		refuseCustomRule(w, 409, "custom_rule_conflict", "Rule ID '"+rule.Id+"' conflicts with a standard Cartography rule. Please choose a different ID.", nil)
		return
	}
	if !canSaveCustomRule(w, rule) {
		return
	}
	if _, taken := f.rules[rule.Id]; taken {
		refuseCustomRule(w, 409, "custom_rule_conflict", "Custom rule with id '"+rule.Id+"' already exists", nil)
		return
	}
	f.rules[rule.Id] = rule
	answerCustomRule(w, 201, savedCustomRule(rule))
}

func (f *customRuleAPI) read(w http.ResponseWriter, r *http.Request) {
	if rule, found := f.find(w, r); found {
		answerCustomRule(w, 200, savedCustomRule(rule))
	}
}

func (f *customRuleAPI) update(w http.ResponseWriter, r *http.Request) {
	rule, ok := readCustomRule(w, r)
	if !ok {
		return
	}
	current, found := f.find(w, r)
	if !found || f.onUpdate != nil && f.onUpdate(w, rule) {
		return
	}
	if rule.Id != current.Id {
		refuseCustomRule(w, 400, "bad_request", "Cannot modify rule ID.", nil)
		return
	}
	if !canSaveCustomRule(w, rule) {
		return
	}
	f.rules[rule.Id] = rule
	answerCustomRule(w, 200, savedCustomRule(rule))
}

func (f *customRuleAPI) delete(w http.ResponseWriter, r *http.Request) {
	if rule, found := f.find(w, r); found {
		delete(f.rules, rule.Id)
		answerCustomRule(w, 200, map[string]any{"id": rule.Id, "status": "deleted", "findings_deleted": 0})
	}
}

func (f *customRuleAPI) find(w http.ResponseWriter, r *http.Request) (api.CustomRuleRequest, bool) {
	rule, found := f.rules[r.PathValue("id")]
	if !found {
		refuseCustomRule(w, 404, "not_found", "Custom rule '"+r.PathValue("id")+"' not found", nil)
	}
	return rule, found
}

func (f *customRuleAPI) details(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, custom := f.rules[id]; !custom && !f.builtIn[id] {
		refuseCustomRule(w, 404, "not_found", "Rule "+id+" not found", nil)
		return
	}
	answerCustomRule(w, 200, json.RawMessage(`{
		"id": "a-rule", "name": "A rule", "description": "Finds something.", "tags": [], "references": [], "queries": {},
		"custom_rule": false, "rules_page_visible": true, "frameworks": [], "factors": [], "attack_path_id": null,
		"disabled": false, "disabled_reason": null, "disabled_at": null, "disabled_by": null, "disabled_until": null,
		"exec_status": "NEVER", "error": null, "error_code": null, "error_hint": null,
		"last_ok_at": null, "last_duration_ms": null, "last_finding_date": null,
		"findings_count": 0, "accepted_count": 0, "history_count": 0,
		"total_assets": null, "failing_assets": null, "passing_assets": null, "dedup_keys": {}
	}`))
}

// savedCustomRule adds what only the server knows.
func savedCustomRule(rule api.CustomRuleRequest) api.CustomRuleResponse {
	saved := api.CustomRuleResponse{
		Id: rule.Id, Name: rule.Name, Description: rule.Description, Version: 1,
		Tags: []string{}, References: []api.CustomReferenceResponse{},
		AllowCommunityContribution: rule.AllowCommunityContribution != nil && *rule.AllowCommunityContribution,
		CreatedBy: api.UserRef{
			Id: "client_example", Name: nullable.NewNullableWithValue("client_example"),
			Email: nullable.NewNullableWithValue(""), AvatarUrl: nullable.NewNullNullable[string](),
		},
	}
	if rule.Tags != nil {
		saved.Tags = append(saved.Tags, *rule.Tags...)
	}
	if rule.References != nil {
		for _, reference := range *rule.References {
			saved.References = append(saved.References, api.CustomReferenceResponse(reference))
		}
	}
	for _, fact := range rule.Facts {
		answer := api.CustomFactResponse{
			Id: fact.Id, Name: fact.Name, Description: fact.Description, Module: "AWS",
			CypherQuery: fact.CypherQuery, CypherVisualQuery: fact.CypherVisualQuery,
			AssetLabel: fact.AssetLabel, AssetIdField: fact.AssetIdField, EffectiveIdentityFields: []string{"id"},
			IdentityFields: fact.IdentityFields, DisplayField: fact.DisplayField,
		}
		if !answer.IdentityFields.IsSpecified() {
			answer.IdentityFields.SetNull()
		}
		if !answer.DisplayField.IsSpecified() {
			answer.DisplayField.SetNull()
		}
		saved.Facts = append(saved.Facts, answer)
	}
	return saved
}

// readCustomRule refuses null for a list, and a required setting that is missing or
// empty, as the API does.
func readCustomRule(w http.ResponseWriter, r *http.Request) (api.CustomRuleRequest, bool) {
	var rule api.CustomRuleRequest
	var lists struct{ Tags, References json.RawMessage }
	body, _ := io.ReadAll(r.Body)
	invalid := json.Unmarshal(body, &rule) != nil || json.Unmarshal(body, &lists) != nil ||
		string(lists.Tags) == "null" || string(lists.References) == "null" ||
		len(rule.Facts) == 0 || slices.Contains([]string{rule.Id, rule.Name, rule.Description}, "")
	for _, fact := range rule.Facts {
		invalid = invalid || slices.Contains([]string{
			fact.Id, fact.Name, fact.Description, fact.CypherQuery, fact.CypherVisualQuery, fact.AssetLabel, fact.AssetIdField,
		}, "")
	}
	if invalid {
		refuseCustomRule(w, 422, "invalid_input", "Request validation failed", map[string]any{"errors": []any{
			map[string]any{"type": "invalid", "loc": []string{"body"}, "msg": "Input should be valid"},
		}})
	}
	return rule, !invalid
}

// canSaveCustomRule refuses a query without a limit. A refusal holds a sample of
// the assets that the rule's other queries found.
func canSaveCustomRule(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
	for _, fact := range rule.Facts {
		if !strings.Contains(fact.CypherQuery, "LIMIT") {
			message := "The rule would fail in the findings sync, so it was not saved: Cypher query must include a LIMIT clause."
			refuseCustomRule(w, 422, "custom_rule_test_failed", message, map[string]any{
				"message": message,
				"test_run": map[string]any{"ok": false, "can_save": false, "facts": []any{map[string]any{
					"fact_id": fact.Id, "ok": false, "blocks_save": true, "findings_count": 1, "duration_ms": 0,
					"sample":     []any{map[string]any{"display_name": "example-bucket", "asset_label": "AWSS3Bucket", "asset_id": "example-bucket", "fields": map[string]any{}}},
					"error_code": "invalid_fact", "error": "Cypher query must include a LIMIT clause.", "error_hint": nil, "collision": nil,
				}}},
			})
			return false
		}
	}
	return true
}

func refuseCustomRule(w http.ResponseWriter, status int, code, message string, details any) {
	answerCustomRule(w, status, map[string]any{"success": false, "error": code, "message": message, "details": details})
}

func answerCustomRule(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// hangUp ends the connection without an answer.
func hangUp(w http.ResponseWriter) {
	connection, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(err)
	}
	_ = connection.Close()
}
