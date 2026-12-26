package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// The other tests use credentialFake. The tests in this file send the same requests to
// the fake and, with TF_ACC=1, to the tenant in the SUBIMAGE_ variables, and expect the
// same answers from both. So a fake that behaves in another way than Subimage fails.
//
// A message never has a value from an answer, because an answer can hold a tenant's own
// data. It names the field and its JSON type.

// credentialFields describes a JSON object by its fields. A field is one of these:
//   - The name of a JSON type. For "array" and "object", the content can be anything.
//   - A value that the provider depends on, after an equals sign, such as "=verifying".
//   - A credentialFields, for an object with exactly these fields.
//   - A list with one description, for an array where each item is like that, or an empty
//     list, for an empty array.
type credentialFields = map[string]any

// credentialAnswer describes a credential. The name, the type, and the revision are in
// every answer.
func credentialAnswer(status, rejectionReason string, secretRef, state credentialFields) credentialFields {
	return credentialFields{
		"credential_id": "string", "type_id": "string", "provider": "string", "name": "string",
		"status": status, "rejection_reason": rejectionReason, "unverified": "boolean", "verified": []any{}, "verified_at": "null",
		"secret_ref": secretRef, "state": state, "revision": "number", "external_id": "null", "allowed_consumers": "null",
		"installed_by": "string", "installed_at": "string", "created_at": "string", "updated_at": "string",
	}
}

func credentialRoleState(verificationNote string) credentialFields {
	return credentialFields{
		"account_ids": []any{"string"}, "management_account_ids": []any{}, "verification_note": verificationNote,
		"organization_account_ids": []any{}, "organization_root_ids": credentialFields{},
	}
}

func credentialRefusal(code string, details any) credentialFields {
	return credentialFields{"success": "boolean", "error": "=" + code, "message": "string", "details": details}
}

// A role for an account that nobody set up, and a token that GitHub never issued. Neither
// can work, so each verification fails, and nothing uses them.
func TestAccFakeMatchesSubimageCredentials(t *testing.T) {
	const (
		role  = `{"type_id":"aws.scan_role","name":"{name}","state":{"account_ids":["123456789012"]}}`
		token = `{"type_id":"github.pat","name":"{name}","secret":"tf-acc-not-a-token"}`
	)
	noSecret := credentialFields{"store": "=none"}
	stored := credentialFields{"store": "=vault", "provider": "string", "selector": "string"}
	tokenState := credentialFields{
		"api_url": "string", "web_url": "null", "selected_orgs": []any{}, "host": "string", "login": "null",
		"orgs": []any{}, "package_orgs": []any{}, "expires_at": "null",
	}
	// In a path and a body, {credential} is the ID in the last answer with a credential,
	// {revision} is its revision, and {name} is a name that only this run uses.
	steps := []credentialContractStep{
		{name: "the types", request: "GET /api/credentials/types", onlyItem: "aws.scan_role", status: 200, want: credentialFields{
			"permissions": "array", "secret_stores": "array", "types": "array",
			"items": []any{credentialFields{
				"id": "string", "provider": "string", "primitive": "string", "acquisition": "string", "stores": []any{}, "available": "boolean",
				"one_per_tenant": "boolean", "unattended": "boolean", "emits": []any{}, "permissions": []any{"string"},
				"description":   credentialFields{"label": "string", "summary": "string", "details": "string"},
				"settings_form": "array", "secret_form": []any{}, "setup": "string", "state_schema": "object",
			}},
		}},
		{name: "the setup values", request: "GET /api/credentials/types/aws.scan_role/setup", status: 200, want: credentialFields{
			"missing": "null",
			"values": []any{credentialFields{
				"key": "string", "label": "string", "value": "string", "use": "string", "kind": "string", "when": credentialFields{},
			}},
		}},
		{name: "the setup values of an unknown type", request: "GET /api/credentials/types/aws.tf-acc-unknown/setup", status: 404, want: credentialRefusal("not_found", "null")},

		{name: "a create of an unknown type", request: "POST /api/credentials", key: "unknown-type", body: `{"type_id":"aws.tf-acc-unknown","name":"{name}"}`, status: 422, want: credentialRefusal("unknown_credential_type", "null")},
		{name: "a create with an unknown setting", request: "POST /api/credentials", key: "unknown-setting", body: `{"type_id":"aws.scan_role","name":"{name}","state":{"account_ids":["123456789012"],"unknown":"x"}}`, status: 422, want: credentialRefusal("invalid_input", "null")},
		{name: "a create without an account", request: "POST /api/credentials", key: "no-account", body: `{"type_id":"aws.scan_role","name":"{name}"}`, status: 422, want: credentialRefusal("invalid_input", credentialFields{"message": "string", "validation_errors": "array"})},
		{name: "a create of a role with a secret", request: "POST /api/credentials", key: "role-secret", body: `{"type_id":"aws.scan_role","name":"{name}","secret":"tf-acc-not-a-secret","state":{"account_ids":["123456789012"]}}`, status: 422, want: credentialRefusal("invalid_input", "null")},
		{name: "a create of a token without a secret", request: "POST /api/credentials", key: "no-secret", body: `{"type_id":"github.pat","name":"{name}"}`, status: 422, want: credentialRefusal("invalid_input", "null")},

		{name: "a create", request: "POST /api/credentials", key: "role", body: role, status: 201, want: credentialAnswer("=verifying", "null", noSecret, credentialRoleState("null"))},
		{name: "a verification that failed", request: "GET /api/credentials/{credential}", untilVerified: true, status: 200, want: credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},
		{name: "the same create again", request: "POST /api/credentials", key: "role", body: role, status: 201, want: credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},
		{name: "another create with the same key", request: "POST /api/credentials", key: "role", body: token, status: 422, want: credentialRefusal("idempotency_key_reused", "null")},
		{name: "the list", request: "GET /api/credentials?type_id=aws.scan_role&limit=100&offset=0", onlyItem: "{credential}", status: 200, want: credentialFields{
			"items":       []any{credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},
			"total_count": "number", "limit": "number", "offset": "number",
		}},

		{name: "a new name", request: "PATCH /api/credentials/{credential}", body: `{"name":"{name}-renamed","expected_revision":{revision}}`, status: 200, want: credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},
		{name: "an outdated revision", request: "PATCH /api/credentials/{credential}", body: `{"name":"{name}-conflict","expected_revision":1}`, status: 409, want: credentialRefusal("credential_changed", "null")},
		{name: "an update with an unknown setting", request: "PATCH /api/credentials/{credential}", body: `{"state":{"unknown":"x"}}`, status: 422, want: credentialRefusal("invalid_input", "null")},
		{name: "new settings", request: "PATCH /api/credentials/{credential}", body: `{"state":{"account_ids":["123456789012"]},"expected_revision":{revision}}`, status: 200, want: credentialAnswer("=verifying", "string", noSecret, credentialRoleState("string"))},
		{name: "new settings that failed", request: "GET /api/credentials/{credential}", untilVerified: true, status: 200, want: credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},
		{name: "another verification", request: "POST /api/credentials/{credential}/verify", status: 200, want: credentialAnswer("=verifying", "string", noSecret, credentialRoleState("string"))},
		{name: "another verification that failed", request: "GET /api/credentials/{credential}", untilVerified: true, status: 200, want: credentialAnswer("=needs_reinstall", "string", noSecret, credentialRoleState("string"))},

		{name: "a delete", request: "DELETE /api/credentials/{credential}", status: 200, want: credentialFields{"success": "boolean", "error": "null", "message": "string"}},
		{name: "a deleted credential", request: "GET /api/credentials/{credential}", status: 404, want: credentialRefusal("not_found", "null")},
		{name: "the create of a deleted credential again", request: "POST /api/credentials", key: "role", body: role, status: 409, want: credentialRefusal("idempotency_item_missing", "null")},

		{name: "a create with a secret", request: "POST /api/credentials", key: "token", body: token, status: 201, want: credentialAnswer("=verifying", "null", stored, tokenState)},
		{name: "a secret that was refused", request: "GET /api/credentials/{credential}", untilVerified: true, status: 200, want: credentialAnswer("=needs_reinstall", "string", stored, tokenState)},
		{name: "a new secret with a revision", request: "PATCH /api/credentials/{credential}", body: `{"secret":"tf-acc-not-a-token","expected_revision":{revision}}`, status: 422, want: credentialRefusal("invalid_input", "null")},

		{name: "a read of a missing credential", request: "GET /api/credentials/tf-acc-missing", status: 404, want: credentialRefusal("not_found", "null")},
		{name: "an update of a missing credential", request: "PATCH /api/credentials/tf-acc-missing", body: `{"name":"{name}"}`, status: 404, want: credentialRefusal("not_found", "null")},
		{name: "a verification of a missing credential", request: "POST /api/credentials/tf-acc-missing/verify", status: 404, want: credentialRefusal("not_found", "null")},
		{name: "a delete of a missing credential", request: "DELETE /api/credentials/tf-acc-missing", status: 404, want: credentialRefusal("not_found", "null")},

		{name: "an unknown path", request: "GET /api/credentials/tf-acc-missing/unknown", status: 404, want: "text/plain"},
		{name: "a method that the path doesn't take", request: "GET /api/credentials/tf-acc-missing/verify", status: 404, want: "text/plain"},
	}

	t.Run("the fake", func(t *testing.T) {
		fake := newCredentialFake(t)
		fake.refusals = 1000
		t.Cleanup(func() {
			if len(fake.credentials) > 0 {
				t.Errorf("the test left %d credentials", len(fake.credentials))
			}
		})
		runCredentialContract(t, 10*time.Millisecond, steps)
	})
	t.Run("the tenant", func(t *testing.T) {
		needCredentialTenant(t)
		runCredentialContract(t, 2*time.Second, steps)
	})
}

// The settings and the secrets of the types that the tests use. This is a part of
// Subimage, and the same for every tenant, so a message can show it.
func TestAccFakeMatchesSubimageCredentialTypes(t *testing.T) {
	want := map[string]credentialContractType{
		"aws.scan_role": {
			Primitive: "federated", Acquisition: "console",
			Settings: map[string]any{"account_ids": nil, "management_account_ids": nil},
			Computed: []string{"organization_account_ids", "organization_root_ids", "verification_note"},
		},
		"aws.secrets_role": {
			Primitive: "federated", Acquisition: "console", OnePerTenant: true, Required: []string{"account_id"},
			Settings: map[string]any{"account_id": nil}, Computed: []string{"external_id"}, KeptOnEdit: []string{"external_id"},
		},
		"aws.bucket_role": {
			Primitive: "federated", Acquisition: "console", Required: []string{"account_ids", "purpose"},
			Settings: map[string]any{"account_ids": nil, "purpose": nil}, Computed: []string{"external_id", "role_name", "verification_note"},
		},
		"github.pat": {
			Primitive: "customer_secret", Acquisition: "paste",
			Settings: map[string]any{"api_url": "https://api.github.com/graphql", "web_url": nil, "selected_orgs": nil},
			Computed: []string{"expires_at", "host", "login", "orgs", "package_orgs"}, Secret: map[string]bool{"token": true},
		},
		"github.app": {
			Primitive: "brokered", Acquisition: "redirect", OnePerTenant: true,
			Computed: []string{"account", "api_url", "host", "installations", "orgs", "status"},
		},
		"gcp.gke_workload": {
			Primitive: "federated", Acquisition: "console", Computed: []string{"organization_names", "verification_note"},
		},
		"snowflake.key_pair": {
			Primitive: "customer_secret", Acquisition: "paste", Required: []string{"account", "user"},
			Settings: map[string]any{"account": nil, "user": nil}, Secret: map[string]bool{"private_key": true, "passphrase": false},
		},
	}

	t.Run("the fake", func(t *testing.T) {
		newCredentialFake(t)
		checkCredentialTypes(t, want)
	})
	t.Run("the tenant", func(t *testing.T) {
		needCredentialTenant(t)
		checkCredentialTypes(t, want)
	})
}

// credentialContractType is what the provider reads about a type.
type credentialContractType struct {
	Primitive, Acquisition string
	OnePerTenant           bool
	// Settings has the default of each setting that a user can write.
	Settings map[string]any
	// Computed are the settings that Subimage sets, and KeptOnEdit are those of them that
	// an update leaves as they are.
	Computed, KeptOnEdit, Required []string
	// Secret says of each field of the secret whether it's required.
	Secret map[string]bool
}

func checkCredentialTypes(t *testing.T, want map[string]credentialContractType) {
	t.Helper()
	answer := newCredentialPlainClient(t).send(t, "GET /api/credentials/types", "", "")
	var catalog struct {
		Items []struct {
			ID           string `json:"id"`
			Primitive    string `json:"primitive"`
			Acquisition  string `json:"acquisition"`
			OnePerTenant bool   `json:"one_per_tenant"`
			SecretForm   []struct {
				Name     string `json:"name"`
				Required bool   `json:"required"`
			} `json:"secret_form"`
			StateSchema struct {
				Required   []string                  `json:"required"`
				Properties map[string]map[string]any `json:"properties"`
			} `json:"state_schema"`
		} `json:"items"`
	}
	if err := json.Unmarshal(answer.body, &catalog); err != nil {
		t.Fatalf("GET /api/credentials/types answered %d with something else than the types", answer.status)
	}
	got := map[string]credentialContractType{}
	for _, item := range catalog.Items {
		if _, used := want[item.ID]; !used {
			continue
		}
		found := credentialContractType{Primitive: item.Primitive, Acquisition: item.Acquisition, OnePerTenant: item.OnePerTenant}
		found.Required = append(found.Required, slices.Sorted(slices.Values(item.StateSchema.Required))...)
		for _, name := range slices.Sorted(maps.Keys(item.StateSchema.Properties)) {
			setting := item.StateSchema.Properties[name]
			if setting["x-kept-on-edit"] == true {
				found.KeptOnEdit = append(found.KeptOnEdit, name)
			}
			if setting["readOnly"] == true {
				found.Computed = append(found.Computed, name)
				continue
			}
			if found.Settings == nil {
				found.Settings = map[string]any{}
			}
			found.Settings[name] = setting["default"]
		}
		for _, field := range item.SecretForm {
			if found.Secret == nil {
				found.Secret = map[string]bool{}
			}
			found.Secret[field.Name] = field.Required
		}
		got[item.ID] = found
	}
	for id, want := range want {
		if got := got[id]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s is\n%+v\nwant\n%+v", id, got, want)
		}
	}
}

type credentialContractStep struct {
	name, request, body string
	// key makes the idempotency key. Two steps with the same key send the same one.
	key string
	// onlyItem is the ID of the only item of a list to compare. The others belong to
	// somebody else, or are other types.
	onlyItem string
	// untilVerified sends the request until the credential isn't verifying any more.
	untilVerified bool

	status int
	// want is a credentialFields, or the media type of an answer that isn't JSON.
	want any
}

func needCredentialTenant(t *testing.T) {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC isn't set")
	}
}

func runCredentialContract(t *testing.T, poll time.Duration, steps []credentialContractStep) {
	t.Helper()
	api := newCredentialPlainClient(t)
	name := "tf-acc-" + acctest.RandString(12)
	t.Cleanup(func() { api.deleteCredentials(t, name) })
	id, revision := "none", "0"
	for _, step := range steps {
		fill := strings.NewReplacer("{credential}", id, "{revision}", revision, "{name}", name).Replace
		key := ""
		if step.key != "" {
			key = name + "-" + step.key
		}
		answer := api.send(t, fill(step.request), key, fill(step.body))
		for deadline := time.Now().Add(3 * time.Minute); step.untilVerified && answer.object["status"] == credentialVerifying; {
			if time.Now().After(deadline) {
				t.Fatalf("%s: Subimage still verifies the credential after 3 minutes", step.name)
			}
			time.Sleep(poll)
			answer = api.send(t, fill(step.request), key, fill(step.body))
		}

		if answer.status != step.status {
			t.Errorf("%s: %s has the status %d, want %d", step.name, step.request, answer.status, step.status)
		}
		media, fields := "application/json", step.want
		if text, plain := step.want.(string); plain {
			media, fields = text, nil
		}
		if answer.media != media {
			t.Errorf("%s: %s has the content type %q, want %q", step.name, step.request, answer.media, media)
		}
		if step.onlyItem != "" {
			answer.keepItem(fill(step.onlyItem))
		}
		if fields != nil {
			for _, difference := range credentialDifferences("the answer", fields, answer.object) {
				t.Errorf("%s: %s: %s", step.name, step.request, difference)
			}
		}
		if found, ok := answer.object["credential_id"].(string); ok {
			id = found
			revision = fmt.Sprint(answer.object["revision"])
		}
	}
}

// credentialDifferences names each field that isn't as described, and never its value.
func credentialDifferences(path string, want, got any) []string {
	kind := "null"
	switch got.(type) {
	case string:
		kind = "string"
	case bool:
		kind = "boolean"
	case float64:
		kind = "number"
	case []any:
		kind = "array"
	case map[string]any:
		kind = "object"
	}
	var differences []string
	switch want := want.(type) {
	case string:
		if value, exact := strings.CutPrefix(want, "="); exact {
			if got != value {
				return []string{fmt.Sprintf("%s isn't %q", path, value)}
			}
		} else if kind != want {
			return []string{fmt.Sprintf("%s is of type %s, want %s", path, kind, want)}
		}
	case []any:
		items, isList := got.([]any)
		switch {
		case !isList:
			return []string{fmt.Sprintf("%s is of type %s, want array", path, kind)}
		case (len(items) == 0) != (len(want) == 0):
			return []string{fmt.Sprintf("%s has %d items, want items: %t", path, len(items), len(want) > 0)}
		}
		for i, item := range items {
			differences = append(differences, credentialDifferences(fmt.Sprintf("%s[%d]", path, i), want[0], item)...)
		}
	case credentialFields:
		members, isObject := got.(map[string]any)
		if !isObject {
			return []string{fmt.Sprintf("%s is of type %s, want object", path, kind)}
		}
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if member, exists := members[name]; exists {
				differences = append(differences, credentialDifferences(path+"."+name, want[name], member)...)
			} else {
				differences = append(differences, path+" has no "+name)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(members)) {
			if _, exists := want[name]; !exists {
				differences = append(differences, path+" also has "+name)
			}
		}
	}
	return differences
}

// credentialPlainClient sends plain HTTP requests to the tenant in the SUBIMAGE_
// variables, without the retries and the types of the provider's client.
type credentialPlainClient struct{ endpoint, token string }

// credentialPlainHTTP never follows a redirect, because the requests carry the client
// secret and the access token.
var credentialPlainHTTP = &http.Client{
	Timeout:       time.Minute,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type credentialPlainAnswer struct {
	status int
	media  string
	body   []byte
	object map[string]any
}

func newCredentialPlainClient(t *testing.T) *credentialPlainClient {
	t.Helper()
	tokenURL := os.Getenv("SUBIMAGE_TOKEN_URL")
	if tokenURL == "" {
		tokenURL = client.DefaultTokenURL
	}
	answer, err := credentialPlainHTTP.PostForm(tokenURL, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {os.Getenv("SUBIMAGE_CLIENT_ID")}, "client_secret": {os.Getenv("SUBIMAGE_CLIENT_SECRET")},
	})
	if err != nil {
		t.Fatal("the sign-in got no answer")
	}
	defer answer.Body.Close()
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(answer.Body).Decode(&token); err != nil || token.AccessToken == "" {
		t.Fatalf("the sign-in has the status %d, and no access token", answer.StatusCode)
	}
	return &credentialPlainClient{endpoint: strings.TrimSuffix(os.Getenv("SUBIMAGE_ENDPOINT"), "/"), token: token.AccessToken}
}

func (c *credentialPlainClient) send(t *testing.T, call, key, body string) credentialPlainAnswer {
	t.Helper()
	method, path, _ := strings.Cut(call, " ")
	request, err := http.NewRequest(method, c.endpoint+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("can't make a %s request. Check SUBIMAGE_ENDPOINT.", method)
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response, err := credentialPlainHTTP.Do(request)
	if err != nil {
		t.Fatalf("a %s request got no answer", method)
	}
	defer response.Body.Close()
	answer := credentialPlainAnswer{status: response.StatusCode, object: map[string]any{}}
	answer.media, _, _ = mime.ParseMediaType(response.Header.Get("Content-Type"))
	if answer.body, err = io.ReadAll(response.Body); err != nil {
		t.Fatalf("the answer to a %s request stopped early", method)
	}
	_ = json.Unmarshal(answer.body, &answer.object)
	return answer
}

func (a credentialPlainAnswer) keepItem(id string) {
	items, _ := a.object["items"].([]any)
	a.object["items"] = slices.DeleteFunc(items, func(item any) bool {
		fields, _ := item.(map[string]any)
		return fields["id"] != id && fields["credential_id"] != id
	})
}

// deleteCredentials deletes each credential whose name starts with this one. It also
// finds a credential that a failed step made.
func (c *credentialPlainClient) deleteCredentials(t *testing.T, name string) {
	t.Helper()
	var ids []string
	for offset, total := 0, 1; offset < total; offset += 100 {
		page := c.send(t, fmt.Sprintf("GET /api/credentials?limit=100&offset=%d", offset), "", "")
		if page.status != 200 {
			t.Fatalf("can't list the credentials, so some named %s can be left: status %d", name, page.status)
		}
		count, _ := page.object["total_count"].(float64)
		total = int(count)
		items, _ := page.object["items"].([]any)
		for _, item := range items {
			fields, _ := item.(map[string]any)
			found, _ := fields["name"].(string)
			if id, _ := fields["credential_id"].(string); strings.HasPrefix(found, name) {
				ids = append(ids, id)
			}
		}
	}
	for _, id := range ids {
		if answer := c.send(t, "DELETE /api/credentials/"+id, "", ""); answer.status != 200 {
			t.Errorf("can't delete a credential named %s: status %d", name, answer.status)
		}
	}
}
