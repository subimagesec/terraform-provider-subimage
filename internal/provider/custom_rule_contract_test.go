package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// TestAccFakeMatchesSubimageCustomRules sends the same requests to the fake and,
// with TF_ACC=1, to the tenant in the SUBIMAGE_ environment variables. Both have
// to give the answers in customRuleContract.
func TestAccFakeMatchesSubimageCustomRules(t *testing.T) {
	// The tenant is first, because the fake replaces its environment variables.
	if os.Getenv("TF_ACC") != "" {
		t.Run("tenant", checkCustomRuleContract)
	}
	t.Run("fake", func(t *testing.T) {
		setCustomRuleTenant(t, newCustomRuleAPI(t))
		checkCustomRuleContract(t)
	})
}

// The requests run in this order. In the fields of an answer, a string is the JSON
// type of a value, and "array" and "object" stand for any content.
var customRuleContract = []struct {
	name, request, body string
	status              int
	contentType, code   string
	fields              string
}{
	{
		name:    "a route that Subimage doesn't have",
		request: "GET /api/findings/tf-acc-unknown",
		status:  404, contentType: "text/plain",
	},
	{
		name:    "a list of custom rules, which Subimage doesn't have either",
		request: "GET /api/findings/custom-rules",
		status:  404, contentType: "text/plain",
	},
	{
		name:    "read a missing rule",
		request: "GET /api/findings/custom-rules/tf-acc-rule",
		status:  404, contentType: "application/json", code: "not_found",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "update a missing rule",
		request: "PUT /api/findings/custom-rules/tf-acc-rule",
		body:    customRuleBody("tf-acc-rule", "RETURN b.id AS id LIMIT 10"),
		status:  404, contentType: "application/json", code: "not_found",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "delete a missing rule",
		request: "DELETE /api/findings/custom-rules/tf-acc-rule",
		status:  404, contentType: "application/json", code: "not_found",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "details of a missing rule",
		request: "GET /api/findings/details/tf-acc-rule",
		status:  404, contentType: "application/json", code: "not_found",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "create with null for a list",
		request: "POST /api/findings/custom-rules",
		body:    strings.Replace(customRuleBody("tf-acc-rule", "RETURN b.id AS id LIMIT 10"), `"tags": []`, `"tags": null`, 1),
		status:  422, contentType: "application/json", code: "invalid_input",
		fields: `{"success": "boolean", "error": "string", "message": "string",
			"details": {"errors": [{"type": "string", "loc": ["string"], "msg": "string"}]}}`,
	},
	{
		name:    "create without the required settings",
		request: "POST /api/findings/custom-rules",
		body:    `{}`,
		status:  422, contentType: "application/json", code: "invalid_input",
		fields: `{"success": "boolean", "error": "string", "message": "string",
			"details": {"errors": [{"type": "string", "loc": ["string"], "msg": "string"}]}}`,
	},
	{
		name:    "create without facts",
		request: "POST /api/findings/custom-rules",
		body:    `{"id": "tf-acc-rule", "name": "Test rule", "description": "Finds nothing.", "facts": []}`,
		status:  422, contentType: "application/json", code: "invalid_input",
		fields: `{"success": "boolean", "error": "string", "message": "string",
			"details": {"errors": [{"type": "string", "loc": ["string"], "msg": "string"}]}}`,
	},
	{
		name:    "create with a query that has no LIMIT",
		request: "POST /api/findings/custom-rules",
		body:    customRuleBody("tf-acc-rule", "RETURN b.id AS id"),
		status:  422, contentType: "application/json", code: "custom_rule_test_failed",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": {
			"message": "string",
			"test_run": {"ok": "boolean", "can_save": "boolean", "facts": [{
				"fact_id": "string", "ok": "boolean", "blocks_save": "boolean", "findings_count": "number", "duration_ms": "number",
				"sample": "array", "error_code": "string", "error": "string", "error_hint": "null", "collision": "null"
			}]}
		}}`,
	},
	{
		// The query has no LIMIT, so that this can't save a rule even if the ID is free.
		name:    "create with the ID of a built-in rule",
		request: "POST /api/findings/custom-rules",
		body:    customRuleBody("container_image_not_found", "RETURN b.id AS id"),
		status:  409, contentType: "application/json", code: "custom_rule_conflict",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "create with every setting",
		request: "POST /api/findings/custom-rules",
		body: `{
			"id": "tf-acc-rule", "name": "Test rule", "description": "Finds nothing.",
			"tags": ["aws"], "references": [{"title": "Guide", "url": "https://example.com"}], "allow_community_contribution": false,
			"facts": [{
				"id": "tf-acc-fact", "name": "Test fact", "description": "Finds nothing.",
				"cypher_query": "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b.id AS id, b.name AS name LIMIT 10",
				"cypher_visual_query": "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b LIMIT 10",
				"asset_label": "AWSS3Bucket", "asset_id_field": "id", "identity_fields": ["id"], "display_field": "name"
			}]
		}`,
		status: 201, contentType: "application/json",
		fields: `{
			"id": "string", "name": "string", "description": "string", "tags": ["string"], "version": "number",
			"references": [{"title": "string", "url": "string"}], "allow_community_contribution": "boolean",
			"created_at": "string", "updated_at": "string",
			"created_by": {"id": "string", "name": "string or null", "email": "string or null", "avatar_url": "string or null"},
			"facts": [{
				"id": "string", "name": "string", "description": "string", "module": "string",
				"cypher_query": "string", "cypher_visual_query": "string", "asset_label": "string", "asset_id_field": "string",
				"identity_fields": ["string"], "effective_identity_fields": ["string"], "display_field": "string"
			}]
		}`,
	},
	{
		name:    "create with an ID that is taken",
		request: "POST /api/findings/custom-rules",
		body:    customRuleBody("tf-acc-rule", "RETURN b.id AS id LIMIT 10"),
		status:  409, contentType: "application/json", code: "custom_rule_conflict",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "update with a query that has no LIMIT",
		request: "PUT /api/findings/custom-rules/tf-acc-rule",
		body:    customRuleBody("tf-acc-rule", "RETURN b.id AS id"),
		status:  422, contentType: "application/json", code: "custom_rule_test_failed",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "object"}`,
	},
	{
		name:    "update the ID",
		request: "PUT /api/findings/custom-rules/tf-acc-rule",
		body:    customRuleBody("tf-acc-rule-2", "RETURN b.id AS id LIMIT 10"),
		status:  400, contentType: "application/json", code: "bad_request",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
	{
		name:    "read the rule, which the refused updates didn't change",
		request: "GET /api/findings/custom-rules/tf-acc-rule",
		status:  200, contentType: "application/json",
		fields: `{
			"id": "string", "name": "string", "description": "string", "tags": ["string"], "version": "number",
			"references": [{"title": "string", "url": "string"}], "allow_community_contribution": "boolean",
			"created_at": "string", "updated_at": "string", "created_by": "object",
			"facts": [{
				"id": "string", "name": "string", "description": "string", "module": "string",
				"cypher_query": "string", "cypher_visual_query": "string", "asset_label": "string", "asset_id_field": "string",
				"identity_fields": ["string"], "effective_identity_fields": ["string"], "display_field": "string"
			}]
		}`,
	},
	{
		name:    "update without the optional settings",
		request: "PUT /api/findings/custom-rules/tf-acc-rule",
		body:    customRuleBody("tf-acc-rule", "RETURN b.id AS id LIMIT 10"),
		status:  200, contentType: "application/json",
		fields: `{
			"id": "string", "name": "string", "description": "string", "tags": [], "version": "number",
			"references": [], "allow_community_contribution": "boolean",
			"created_at": "string", "updated_at": "string", "created_by": "object",
			"facts": [{
				"id": "string", "name": "string", "description": "string", "module": "string",
				"cypher_query": "string", "cypher_visual_query": "string", "asset_label": "string", "asset_id_field": "string",
				"identity_fields": "null", "effective_identity_fields": ["string"], "display_field": "null"
			}]
		}`,
	},
	{
		name:    "details of a custom rule",
		request: "GET /api/findings/details/tf-acc-rule",
		status:  200, contentType: "application/json",
		fields: customRuleDetailFields,
	},
	{
		// This rule needs no module and no framework, so it's on in every tenant.
		name:    "details of a built-in rule",
		request: "GET /api/findings/details/container_image_not_found",
		status:  200, contentType: "application/json",
		fields: customRuleDetailFields,
	},
	{
		name:    "delete the rule",
		request: "DELETE /api/findings/custom-rules/tf-acc-rule",
		status:  200, contentType: "application/json",
		fields: `{"id": "string", "status": "string", "findings_deleted": "number"}`,
	},
	{
		name:    "read the deleted rule",
		request: "GET /api/findings/custom-rules/tf-acc-rule",
		status:  404, contentType: "application/json", code: "not_found",
		fields: `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`,
	},
}

const customRuleDetailFields = `{
	"id": "string", "name": "string", "description": "string", "tags": "array", "references": "array", "queries": "object",
	"custom_rule": "boolean", "rules_page_visible": "boolean", "frameworks": "array", "factors": "array", "attack_path_id": "string or null",
	"disabled": "boolean", "disabled_reason": "string or null", "disabled_at": "string or null", "disabled_by": "object or null", "disabled_until": "string or null",
	"exec_status": "string", "error": "string or null", "error_code": "string or null", "error_hint": "string or null",
	"last_ok_at": "string or null", "last_duration_ms": "number or null", "last_finding_date": "string or null",
	"findings_count": "number", "accepted_count": "number", "history_count": "number",
	"total_assets": "number or null", "failing_assets": "number or null", "passing_assets": "number or null", "dedup_keys": "object"
}`

func customRuleBody(id, returns string) string {
	return fmt.Sprintf(`{
		"id": %q, "name": "Test rule", "description": "Finds nothing.", "tags": [], "references": [],
		"facts": [{
			"id": "tf-acc-fact", "name": "Test fact", "description": "Finds nothing.",
			"cypher_query": "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' %s",
			"cypher_visual_query": "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b LIMIT 10",
			"asset_label": "AWSS3Bucket", "asset_id_field": "id"
		}]
	}`, id, returns)
}

func checkCustomRuleContract(t *testing.T) {
	// Two runs can use the same tenant at once.
	id := "tf-acc-" + acctest.RandString(10)
	api := signInToSubimage(t)
	t.Cleanup(func() {
		for _, rule := range []string{id, id + "-2"} {
			response, _ := sendToSubimage(t, api, "DELETE /api/findings/custom-rules/"+rule, "")
			if response.StatusCode != 200 && response.StatusCode != 404 {
				t.Errorf("HTTP %d for the deletion of the rule %s. Delete it in Subimage", response.StatusCode, rule)
			}
		}
	})

	for _, test := range customRuleContract {
		response, body := sendToSubimage(t, api,
			strings.ReplaceAll(test.request, "tf-acc-rule", id), strings.ReplaceAll(test.body, "tf-acc-rule", id))

		contentType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
		if response.StatusCode != test.status || contentType != test.contentType {
			t.Errorf("%s: HTTP %d with %s, want HTTP %d with %s", test.name, response.StatusCode, contentType, test.status, test.contentType)
			continue
		}
		if test.fields == "" {
			continue
		}
		var want, got any
		if err := json.Unmarshal([]byte(test.fields), &want); err != nil {
			t.Fatalf("%s: the fields in the test: %s", test.name, err)
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("%s: the answer isn't JSON", test.name)
			continue
		}
		for _, difference := range fieldDifferences("answer", want, got) {
			t.Errorf("%s: %s", test.name, difference)
		}
		if refusal, _ := got.(map[string]any); test.code != "" && refusal["error"] != test.code {
			t.Errorf("%s: the error code is %v, want %s", test.name, refusal["error"], test.code)
		}
	}
}

// signInToSubimage returns a plain HTTP client that sends an access token. It
// follows no redirect, which would send the secret or the token to another address.
func signInToSubimage(t *testing.T) *http.Client {
	t.Helper()
	tokenURL := os.Getenv("SUBIMAGE_TOKEN_URL")
	if tokenURL == "" {
		tokenURL = client.DefaultTokenURL
	}
	config := clientcredentials.Config{
		ClientID: os.Getenv("SUBIMAGE_CLIENT_ID"), ClientSecret: os.Getenv("SUBIMAGE_CLIENT_SECRET"),
		TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams,
	}
	plain := &http.Client{
		Timeout:       time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	api := config.Client(context.WithValue(context.Background(), oauth2.HTTPClient, plain))
	api.Timeout, api.CheckRedirect = plain.Timeout, plain.CheckRedirect
	return api
}

// sendToSubimage gives only the type of an error, because its text holds the
// tenant's address.
func sendToSubimage(t *testing.T, api *http.Client, methodAndPath, body string) (*http.Response, []byte) {
	t.Helper()
	method, path, _ := strings.Cut(methodAndPath, " ")
	request, err := http.NewRequest(method, strings.TrimSuffix(os.Getenv("SUBIMAGE_ENDPOINT"), "/")+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("%s: can't make the request: %T", method, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := api.Do(request)
	if err != nil {
		t.Fatalf("%s: no answer, or no sign-in: %T", method, errors.Unwrap(err))
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s: can't read the answer: %T", method, err)
	}
	return response, answer
}

// fieldDifferences compares the names and the types of the fields. It never
// returns a value, because that can be the tenant's own data.
func fieldDifferences(name string, want, got any) []string {
	var differences []string
	switch want := want.(type) {
	case map[string]any:
		object, ok := got.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s is %s, want object", name, jsonType(got))}
		}
		for _, field := range slices.Sorted(maps.Keys(want)) {
			value, ok := object[field]
			if !ok {
				differences = append(differences, fmt.Sprintf("%s.%s is missing", name, field))
				continue
			}
			differences = append(differences, fieldDifferences(name+"."+field, want[field], value)...)
		}
		for _, field := range slices.Sorted(maps.Keys(object)) {
			if _, ok := want[field]; !ok {
				differences = append(differences, fmt.Sprintf("%s.%s is new, and is %s", name, field, jsonType(object[field])))
			}
		}
	case []any:
		array, ok := got.([]any)
		if !ok || len(array) == 0 != (len(want) == 0) {
			return []string{fmt.Sprintf("%s is %s with %d items, want array with %d", name, jsonType(got), len(array), len(want))}
		}
		for i, value := range array {
			differences = append(differences, fieldDifferences(fmt.Sprintf("%s[%d]", name, i), want[0], value)...)
		}
	case string:
		if !slices.Contains(strings.Split(want, " or "), jsonType(got)) {
			differences = append(differences, fmt.Sprintf("%s is %s, want %s", name, jsonType(got), want))
		}
	}
	return differences
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	default:
		return "object"
	}
}
