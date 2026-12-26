package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// credentialFake answers as the credentials API does, and refuses what it refuses.
// TestAccFakeMatchesSubimageCredentials compares the two.
type credentialFake struct {
	*httptest.Server
	t *testing.T

	mu          sync.Mutex
	next        int
	credentials map[string]*credentialFakeItem
	byKey       map[string]credentialFakeCreate
	// bound names the configuration that uses each credential.
	bound map[string]string
	// requests counts the requests that change something, and the verifications.
	requests map[string]int
	bodies   []string

	// old makes the tenant a version of Subimage without credentials.
	old bool
	// odd is a request, such as "POST credentials", whose success has a status that the
	// API doesn't document.
	odd string
	// busyCreates is how many creates are saved while the API says that it's still at work
	// on an earlier try.
	busyCreates int
	// loseCreates is how many creates are saved while their answer is lost.
	loseCreates int
	// loseDeletes is the same for deletes.
	loseDeletes int
	// refusal is the reason, if it isn't the usual one.
	refusal string
	// refusals is how many more verifications the provider refuses.
	refusals int
	// unreachable is how many verifications can't reach the host.
	unreachable int
	// powerless makes the provider accept a credential that has no permission.
	powerless bool
	// brokenVerifications is how many verifications fail with a server error.
	brokenVerifications int
	// pollsLeft is how many reads see a background verification as running, before the
	// one that ends it.
	pollsLeft int
	// verifications counts the verifications that succeeded.
	verifications int
	// signIns are the statuses of the failed sign-ins after the first verification.
	signIns []int
	// setupValues are the setup values of aws.bucket_role, instead of its usual ones.
	setupValues []any
	// refuseSecrets makes the API refuse every new secret, and quote it.
	refuseSecrets bool
	// quotePatches makes the provider refuse every update, and quote the secret.
	quotePatches bool
	// beforePatch runs once, between the provider's read and its update.
	beforePatch func(*credentialFakeItem)
	// whileVerifying runs once, before a background verification ends.
	whileVerifying func(*credentialFakeItem)
}

type credentialFakeItem struct {
	id, typeID, status, reason string
	name                       any
	state                      map[string]any
	secret                     any
	reference                  map[string]any
	revision, polls            int
	verified, unverified       bool
	powerless                  bool
	// verifiedAt is the number of the last verification that succeeded.
	verifiedAt int
	// edited says that the running verification is for a new secret or new settings.
	edited bool
	// quote makes the provider refuse the running verification, and quote the secret.
	quote bool
}

type credentialFakeCreate struct{ body, id string }

func credentialFakeSetting(kind string, more map[string]any) map[string]any {
	setting := map[string]any{"type": kind, "description": "A " + kind + "."}
	maps.Copy(setting, more)
	return setting
}

// credentialFakeOptional is a text that can be null.
func credentialFakeOptional(more map[string]any) map[string]any {
	setting := map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}, "default": nil, "description": "A string."}
	maps.Copy(setting, more)
	return setting
}

func credentialFakeType(id, primitive, acquisition string, secrets []map[string]any, required []any, settings map[string]any, more map[string]any) map[string]any {
	provider, _, _ := strings.Cut(id, ".")
	stores := []any{}
	if len(secrets) > 0 {
		stores = []any{"vault", "aws_secrets_manager"}
	}
	schema := map[string]any{"type": "object", "title": id, "properties": settings}
	if len(required) > 0 {
		schema["required"] = required
	}
	credentialType := map[string]any{
		"id": id, "provider": provider, "primitive": primitive, "acquisition": acquisition, "stores": stores,
		"available": true, "one_per_tenant": false, "unattended": true, "emits": []any{}, "permissions": []any{provider + ".read"},
		"description":   map[string]any{"label": id, "summary": id, "details": id},
		"settings_form": []any{}, "secret_form": append([]map[string]any{}, secrets...), "setup": "# Set up " + id,
		"state_schema": schema,
	}
	maps.Copy(credentialType, more)
	return credentialType
}

func credentialFakeSecretField(name string, required bool) map[string]any {
	return map[string]any{"name": name, "title": name, "type": "secret", "description": name, "required": required, "default": nil, "options": nil, "placeholder": nil}
}

var (
	credentialFakeComputed = map[string]any{"readOnly": true}
	credentialFakeText     = credentialFakeSetting("string", nil)
	credentialFakeTexts    = credentialFakeSetting("array", map[string]any{"items": map[string]any{"type": "string"}})
	credentialFakeFound    = credentialFakeSetting("array", map[string]any{"items": map[string]any{"type": "string"}, "readOnly": true})
)

var credentialFakeTypes = []map[string]any{
	credentialFakeType("aws.scan_role", "federated", "console", nil, nil, map[string]any{
		"account_ids": credentialFakeTexts, "management_account_ids": credentialFakeTexts,
		"verification_note":        credentialFakeOptional(credentialFakeComputed),
		"organization_account_ids": credentialFakeFound,
		"organization_root_ids":    credentialFakeSetting("object", map[string]any{"additionalProperties": map[string]any{"type": "string"}, "readOnly": true}),
	}, nil),
	credentialFakeType("aws.secrets_role", "federated", "console", nil, []any{"account_id"}, map[string]any{
		"account_id":  credentialFakeText,
		"external_id": credentialFakeSetting("string", map[string]any{"readOnly": true, "default": "", "x-kept-on-edit": true}),
	}, map[string]any{"one_per_tenant": true}),
	credentialFakeType("aws.bucket_role", "federated", "console", nil, []any{"purpose", "account_ids"}, map[string]any{
		"purpose": credentialFakeText, "account_ids": credentialFakeTexts,
		"role_name": credentialFakeOptional(credentialFakeComputed), "external_id": credentialFakeOptional(credentialFakeComputed),
		"verification_note": credentialFakeOptional(credentialFakeComputed),
	}, nil),
	credentialFakeType("github.pat", "customer_secret", "paste", []map[string]any{credentialFakeSecretField("token", true)}, nil, map[string]any{
		"api_url":       credentialFakeSetting("string", map[string]any{"default": "https://api.github.com/graphql"}),
		"web_url":       credentialFakeOptional(nil),
		"selected_orgs": credentialFakeTexts,
		"host":          credentialFakeSetting("string", map[string]any{"readOnly": true, "default": "github.com"}),
		"login":         credentialFakeOptional(credentialFakeComputed),
		"orgs":          credentialFakeFound,
		"package_orgs":  credentialFakeFound,
		"expires_at":    credentialFakeOptional(credentialFakeComputed),
	}, nil),
	credentialFakeType("github.app", "brokered", "redirect", nil, nil, map[string]any{
		"account":       credentialFakeSetting("string", map[string]any{"readOnly": true, "default": ""}),
		"status":        credentialFakeSetting("string", map[string]any{"readOnly": true, "default": "active"}),
		"installations": credentialFakeFound,
		"orgs":          credentialFakeFound,
		"host":          credentialFakeSetting("string", map[string]any{"readOnly": true, "default": "github.com"}),
		"api_url":       credentialFakeSetting("string", map[string]any{"readOnly": true, "default": "https://api.github.com/graphql"}),
	}, map[string]any{"one_per_tenant": true, "stores": []any{"vault"}}),
	credentialFakeType("gcp.gke_workload", "federated", "console", nil, nil, map[string]any{
		"verification_note": credentialFakeOptional(credentialFakeComputed), "organization_names": credentialFakeFound,
	}, map[string]any{"available": false}),
	credentialFakeType("snowflake.key_pair", "customer_secret", "paste", []map[string]any{credentialFakeSecretField("private_key", true), credentialFakeSecretField("passphrase", false)}, []any{"account", "user"}, map[string]any{
		"account": credentialFakeText, "user": credentialFakeText,
	}, nil),
}

// These types answer a create, an update, and a verification at once, and verify the
// credential after that.
var credentialFakeBackground = []string{"aws.scan_role", "github.pat"}

func credentialFakeTypeOf(id string) map[string]any {
	i := slices.IndexFunc(credentialFakeTypes, func(credentialType map[string]any) bool { return credentialType["id"] == id })
	if i < 0 {
		return nil
	}
	return credentialFakeTypes[i]
}

func newCredentialFake(t *testing.T) *credentialFake {
	t.Helper()
	fake := &credentialFake{
		t: t, credentials: map[string]*credentialFakeItem{}, byKey: map[string]credentialFakeCreate{},
		bound: map[string]string{}, requests: map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		lifetime := 3600
		if len(fake.signIns) > 0 {
			lifetime = 1
			if fake.requests["POST credentials/{id}/verify"] > 0 {
				status := fake.signIns[0]
				fake.signIns = fake.signIns[1:]
				// The client doesn't wait this long, so it gives up at once.
				w.Header().Set("Retry-After", "3600")
				credentialFakeAnswer(w, status, map[string]any{"error": "example"})
				return
			}
		}
		credentialFakeAnswer(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": lifetime})
	})
	// Subimage answers in plain text for a path that it doesn't have, and also for a
	// method that the path doesn't take.
	mux.HandleFunc("/", http.NotFound)
	for pattern, handler := range map[string]http.HandlerFunc{
		"GET /api/credentials":                  fake.list,
		"POST /api/credentials":                 fake.create,
		"GET /api/credentials/types":            fake.types,
		"GET /api/credentials/types/{id}/setup": fake.setup,
		"GET /api/credentials/{id}":             fake.get,
		"PATCH /api/credentials/{id}":           fake.patch,
		"DELETE /api/credentials/{id}":          fake.delete,
		"POST /api/credentials/{id}/verify":     fake.verify,
	} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if fake.old {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodGet {
				fake.requests[r.Method+" "+strings.TrimPrefix(pattern, r.Method+" /api/")]++
			}
			if fake.odd == r.Method+" "+strings.TrimPrefix(pattern, r.Method+" /api/") {
				w = credentialOddWriter{w}
			}
			handler(w, r)
		})
	}
	fake.Server = httptest.NewServer(mux)
	t.Cleanup(fake.Close)
	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "id")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
	return fake
}

type credentialOddWriter struct{ http.ResponseWriter }

func (w credentialOddWriter) WriteHeader(status int) {
	if status < 300 {
		status = http.StatusAccepted
	}
	w.ResponseWriter.WriteHeader(status)
}

// shortenCredentialWaits makes the waits of the provider fit a test.
func shortenCredentialWaits(t *testing.T) {
	t.Helper()
	before := []time.Duration{credentialSettleLimit, credentialSettlePoll, credentialVerifyFirstWait, credentialVerifyLastWait}
	t.Cleanup(func() {
		credentialSettleLimit, credentialSettlePoll, credentialVerifyFirstWait, credentialVerifyLastWait = before[0], before[1], before[2], before[3]
	})
	credentialSettleLimit, credentialSettlePoll = time.Second, 10*time.Millisecond
	credentialVerifyFirstWait, credentialVerifyLastWait = 10*time.Millisecond, 50*time.Millisecond
}

var credentialProviders = map[string]func() (tfprotov6.ProviderServer, error){
	"subimage": providerserver.NewProtocol6WithError(New("test")()),
}

func credentialFakeAnswer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func credentialFakeRefuse(w http.ResponseWriter, status int, code, message string) {
	credentialFakeAnswer(w, status, map[string]any{"success": false, "error": code, "message": message, "details": nil})
}

func (c *credentialFakeItem) json() map[string]any {
	reference := map[string]any{"store": "none"}
	if c.reference != nil {
		reference = c.reference
	} else if c.secret != nil {
		reference = map[string]any{"store": "vault", "provider": strings.Split(c.typeID, ".")[0], "selector": c.id}
	}
	var verifiedAt, reason any
	verified := []any{}
	if c.verified {
		verifiedAt = time.Date(2026, 1, 2, 3, 4, c.verifiedAt, 0, time.UTC).Format(time.RFC3339)
		if !c.powerless {
			verified = append(verified, map[string]any{"name": "example.read", "coverage": map[string]any{"kind": "known", "scopes": []any{}}})
		}
	}
	if c.reason != "" {
		reason = c.reason
	}
	return map[string]any{
		"credential_id": c.id, "type_id": c.typeID, "provider": strings.Split(c.typeID, ".")[0], "name": c.name, "state": c.state,
		"secret_ref": reference, "status": c.status, "rejection_reason": reason, "unverified": c.unverified && c.status != credentialVerifying,
		"verified": verified, "verified_at": verifiedAt, "revision": c.revision, "allowed_consumers": nil, "external_id": nil,
		"created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z", "installed_at": "2026-01-02T03:04:05Z", "installed_by": "example",
	}
}

func (f *credentialFake) types(w http.ResponseWriter, _ *http.Request) {
	credentialFakeAnswer(w, 200, map[string]any{"items": credentialFakeTypes, "types": credentialFakeTypes, "permissions": []any{}, "secret_stores": []any{}})
}

func credentialFakeSetupValue(key, value string, when map[string]any) map[string]any {
	return map[string]any{"key": key, "label": key, "value": value, "use": "Use " + key, "kind": "text", "when": when}
}

func (f *credentialFake) setup(w http.ResponseWriter, r *http.Request) {
	value := credentialFakeSetupValue
	principal := value("trusted_principal", "arn:aws:iam::123456789012:root", map[string]any{})
	link := value("deploy_role", "https://example.com/deploy", map[string]any{})
	link["kind"] = "link"
	answer := map[string]any{"missing": nil, "values": []any{}}
	if credentialFakeTypeOf(r.PathValue("id")) == nil {
		credentialFakeRefuse(w, 404, "not_found", "unknown credential type "+r.PathValue("id"))
		return
	}
	switch r.PathValue("id") {
	case "aws.scan_role":
		answer["values"] = []any{principal, value("role_name", "ExampleScan", map[string]any{}), link}
	case "aws.bucket_role":
		answer["values"] = []any{principal,
			value("role_name", "ExampleBbot", map[string]any{"purpose": "bbot"}),
			value("external_id", "example-bbot", map[string]any{"purpose": "bbot"}),
			value("role_name", "ExampleSemgrep", map[string]any{"purpose": "semgrep"}),
			value("external_id", "example-semgrep", map[string]any{"purpose": "semgrep"})}
		if f.setupValues != nil {
			answer["values"] = f.setupValues
		}
	case "aws.secrets_role":
		answer["values"] = []any{value("role_name", "ExampleSecrets", map[string]any{})}
		answer["missing"] = "Subimage can't read its own identity."
	}
	credentialFakeAnswer(w, 200, answer)
}

func (f *credentialFake) list(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	matches := []any{}
	for _, id := range slices.Sorted(maps.Keys(f.credentials)) {
		if credential := f.credentials[id]; query.Get("type_id") == "" || query.Get("type_id") == credential.typeID {
			matches = append(matches, credential.json())
		}
	}
	offset, _ := strconv.Atoi(query.Get("offset"))
	limit, _ := strconv.Atoi(query.Get("limit"))
	page := matches[min(offset, len(matches)):min(offset+limit, len(matches))]
	credentialFakeAnswer(w, 200, map[string]any{"items": page, "limit": limit, "offset": offset, "total_count": len(matches)})
}

func (f *credentialFake) find(w http.ResponseWriter, r *http.Request) *credentialFakeItem {
	credential := f.credentials[r.PathValue("id")]
	if credential == nil {
		credentialFakeRefuse(w, 404, "not_found", "Credential not found")
	}
	return credential
}

func (f *credentialFake) get(w http.ResponseWriter, r *http.Request) {
	credential := f.find(w, r)
	if credential == nil {
		return
	}
	if credential.status == credentialVerifying {
		if credential.polls--; credential.polls < 0 {
			if f.whileVerifying != nil {
				f.whileVerifying(credential)
				f.whileVerifying = nil
			}
			f.finish(credential)
		}
	}
	credentialFakeAnswer(w, 200, credential.json())
}

// check verifies a credential. It counts as a change, as it does in the API.
func (f *credentialFake) check(credential *credentialFakeItem, edited bool) {
	credential.edited = edited || credential.edited && credential.status == credentialVerifying
	if slices.Contains(credentialFakeBackground, credential.typeID) {
		credential.status, credential.polls = credentialVerifying, f.pollsLeft
		credential.revision++
		return
	}
	f.finish(credential)
}

func (f *credentialFake) finish(credential *credentialFakeItem) {
	credential.revision++
	switch {
	case credential.quote:
		credential.quote = false
		credential.status, credential.verified, credential.reason = credentialRefused, false, fmt.Sprintf("Invalid secret: %v", credential.secret)
	case f.unreachable > 0 && !credential.edited && credential.verified:
		// A host that is down proves nothing, so the API keeps the last result.
		f.unreachable--
		credential.status = credentialActive
	case f.unreachable > 0:
		f.unreachable--
		credential.status, credential.unverified, credential.verified, credential.reason = credentialActive, true, false, ""
	case f.refusals > 0:
		f.refusals--
		credential.status, credential.unverified, credential.verified, credential.reason = credentialRefused, false, false, "The role can't be assumed yet."
		if f.refusal != "" {
			credential.reason = f.refusal
		}
		if credential.typeID == "aws.scan_role" {
			credential.state["verification_note"] = credential.reason
		}
	default:
		credential.status, credential.unverified, credential.verified, credential.reason = credentialActive, false, true, ""
		f.verifications++
		credential.powerless, credential.verifiedAt = f.powerless, f.verifications
		if credential.typeID == "aws.scan_role" {
			credential.state["verification_note"] = nil
		}
	}
}

// credentialFakeDefaults adds each setting that has no value yet.
func credentialFakeDefaults(properties, state map[string]any) {
	for name, property := range properties {
		if _, exists := state[name]; exists {
			continue
		}
		switch property := property.(map[string]any); property["type"] {
		case "array":
			state[name] = []any{}
		case "object":
			state[name] = map[string]any{}
		default:
			state[name] = property["default"]
		}
	}
}

// merge applies settings as the API does: it ignores computed ones, refuses unknown
// ones, resets null to the default, and rewrites some values.
func (f *credentialFake) merge(w http.ResponseWriter, credentialType, saved, changes map[string]any) (map[string]any, bool) {
	schema := credentialType["state_schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	merged := maps.Clone(saved)
	for name, value := range changes {
		property, exists := properties[name].(map[string]any)
		switch {
		case !exists:
			credentialFakeRefuse(w, 422, "invalid_input", fmt.Sprintf("Unknown settings: %s.", name))
			return nil, false
		case property["readOnly"] == true:
		case value == nil:
			delete(merged, name)
		default:
			switch value := value.(type) {
			case string:
				merged[name] = strings.TrimSuffix(strings.TrimSpace(value), "/")
			case []any:
				unique := []any{}
				for _, item := range value {
					if item := strings.ToLower(strings.TrimSpace(item.(string))); !slices.Contains(unique, any(item)) {
						unique = append(unique, item)
					}
				}
				merged[name] = unique
			default:
				credentialFakeRefuse(w, 422, "invalid_input", name+" has the wrong type.")
				return nil, false
			}
		}
	}
	required, _ := schema["required"].([]any)
	for _, name := range required {
		if merged[name.(string)] == nil {
			credentialFakeRefuse(w, 422, "invalid_input", fmt.Sprintf("%s is required.", name))
			return nil, false
		}
	}
	credentialFakeDefaults(properties, merged)
	if accounts, _ := merged["account_ids"].([]any); credentialType["id"] == "aws.scan_role" && len(accounts) == 0 {
		if management, _ := merged["management_account_ids"].([]any); len(management) == 0 {
			const message = "name at least one account ID or management account ID"
			credentialFakeAnswer(w, 422, map[string]any{"success": false, "error": "invalid_input", "message": message, "details": map[string]any{
				"message": message, "validation_errors": []any{map[string]any{"loc": []any{}, "msg": message, "type": "value_error"}},
			}})
			return nil, false
		}
	}
	return merged, true
}

var credentialFakeARN = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:.+`)

// checkSecret refuses what the API refuses. It returns false after a refusal.
func (f *credentialFake) checkSecret(w http.ResponseWriter, credentialType, body map[string]any, needed bool) bool {
	secret, reference := body["secret"], body["secret_ref"]
	fields := credentialType["secret_form"].([]map[string]any)
	switch {
	case f.refuseSecrets && secret != nil:
		credentialFakeRefuse(w, 422, "invalid_input", fmt.Sprintf("%s refused the value of the secret: %v", credentialType["id"], secret))
		return false
	case len(fields) == 0 && (secret != nil || reference != nil):
		credentialFakeRefuse(w, 422, "invalid_input", fmt.Sprintf("%s holds no secret", credentialType["id"]))
		return false
	case len(fields) == 0:
		return true
	case secret != nil && reference != nil, needed && secret == nil && reference == nil:
		credentialFakeRefuse(w, 422, "invalid_input", "give exactly one of secret or secret_ref")
		return false
	case reference != nil:
		reference := reference.(map[string]any)
		arn, _ := reference["arn"].(string)
		if reference["store"] != "aws_secrets_manager" || !credentialFakeARN.MatchString(arn) {
			credentialFakeRefuse(w, 422, "invalid_input", "secret_ref is invalid")
			return false
		}
		if _, exists := reference["via_credential_id"]; !exists {
			reference["via_credential_id"] = nil
		}
	case secret != nil:
		text, one := secret.(string)
		if one != (len(fields) == 1) || one && text == "" {
			credentialFakeRefuse(w, 422, "invalid_input", "the secret has the wrong form")
			return false
		}
		if !one {
			for name := range secret.(map[string]any) {
				if !slices.ContainsFunc(fields, func(field map[string]any) bool { return field["name"] == name }) {
					credentialFakeRefuse(w, 422, "invalid_input", "unknown "+name)
					return false
				}
			}
			for _, field := range fields {
				if name := field["name"].(string); field["required"] == true && secret.(map[string]any)[name] == nil {
					credentialFakeRefuse(w, 422, "invalid_input", "missing "+name)
					return false
				}
			}
		}
	}
	return true
}

func (f *credentialFake) body(r *http.Request) (string, map[string]any) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Error(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		f.t.Errorf("the request isn't JSON: %s", err)
	}
	f.bodies = append(f.bodies, string(raw))
	return string(raw), body
}

func (f *credentialFake) create(w http.ResponseWriter, r *http.Request) {
	raw, body := f.body(r)
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 16 {
		credentialFakeRefuse(w, 422, "invalid_input", "Idempotency-Key is too short")
		return
	}
	if before, repeated := f.byKey[key]; repeated {
		switch {
		case before.body != raw:
			credentialFakeRefuse(w, 422, "idempotency_key_reused", "The key was used for another request")
		case f.credentials[before.id] == nil:
			credentialFakeRefuse(w, 409, "idempotency_item_missing", "The item was deleted")
		default:
			credentialFakeAnswer(w, 201, f.credentials[before.id].json())
		}
		return
	}
	typeID, _ := body["type_id"].(string)
	credentialType := credentialFakeTypeOf(typeID)
	switch {
	case credentialType == nil:
		credentialFakeRefuse(w, 422, "unknown_credential_type", "unknown credential type "+typeID)
		return
	case credentialType["acquisition"] == "redirect":
		credentialFakeRefuse(w, 422, "invalid_input", typeID+" is created through its redirect flow")
		return
	case credentialType["available"] != true:
		credentialFakeRefuse(w, 422, "credential_type_unavailable", typeID+" is unavailable")
		return
	}
	if credentialType["one_per_tenant"] == true {
		for _, credential := range f.credentials {
			if credential.typeID == typeID {
				credentialFakeRefuse(w, 409, "credential_exists", typeID+" is one per tenant, and this tenant already has one. Edit or delete that one.")
				return
			}
		}
	}
	if !f.checkSecret(w, credentialType, body, true) {
		return
	}
	changes, _ := body["state"].(map[string]any)
	state, ok := f.merge(w, credentialType, map[string]any{}, changes)
	if !ok {
		return
	}
	credential := f.add(typeID, body["name"], state)
	credential.secret, credential.verified = body["secret"], false
	credential.reference, _ = body["secret_ref"].(map[string]any)
	f.check(credential, true)
	f.byKey[key] = credentialFakeCreate{raw, credential.id}
	if f.busyCreates > 0 {
		f.busyCreates--
		// The client doesn't wait this long, so it gives up at once.
		w.Header().Set("Retry-After", "3600")
		credentialFakeRefuse(w, 409, "idempotency_key_in_use", "Another request with this key is still running.")
		return
	}
	if f.loseCreates > 0 {
		f.loseCreates--
		w.WriteHeader(502)
		return
	}
	credentialFakeAnswer(w, 201, credential.json())
}

// add makes a credential that works, as somebody does in Subimage.
func (f *credentialFake) add(typeID string, name any, state map[string]any) *credentialFakeItem {
	f.next++
	credentialFakeDefaults(credentialFakeTypeOf(typeID)["state_schema"].(map[string]any)["properties"].(map[string]any), state)
	credential := &credentialFakeItem{id: fmt.Sprintf("cred_%d", f.next), typeID: typeID, name: name, state: state, status: credentialActive, verified: true}
	if typeID == "aws.secrets_role" {
		state["external_id"] = fmt.Sprintf("random-external-id-%d", f.next)
	}
	f.credentials[credential.id] = credential
	return credential
}

func (f *credentialFake) patch(w http.ResponseWriter, r *http.Request) {
	_, body := f.body(r)
	credential := f.find(w, r)
	if credential == nil {
		return
	}
	if f.beforePatch != nil {
		f.beforePatch(credential)
		f.beforePatch = nil
	}
	rotates := body["secret"] != nil || body["secret_ref"] != nil
	if revision, given := body["expected_revision"].(float64); given {
		if rotates {
			credentialFakeRefuse(w, 422, "invalid_input", "A conditional update can only change the credential name and settings.")
			return
		}
		if int(revision) != credential.revision {
			credentialFakeRefuse(w, 409, "credential_changed", "The credential changed since it was read.")
			return
		}
	}
	credentialType := credentialFakeTypeOf(credential.typeID)
	if !f.checkSecret(w, credentialType, body, false) {
		return
	}
	changes, _ := body["state"].(map[string]any)
	state, ok := f.merge(w, credentialType, credential.state, changes)
	if !ok {
		return
	}
	name, renames := body["name"]
	if renames {
		credential.name = name
	}
	switch {
	case len(changes) > 0 || rotates:
		credential.state = state
		if rotates {
			credential.secret = body["secret"]
			credential.reference, _ = body["secret_ref"].(map[string]any)
		}
		credential.quote = f.quotePatches
		f.check(credential, true)
	case renames:
		credential.revision++
	}
	credentialFakeAnswer(w, 200, credential.json())
}

func (f *credentialFake) delete(w http.ResponseWriter, r *http.Request) {
	credential := f.find(w, r)
	if credential == nil {
		return
	}
	if configuration := f.bound[credential.id]; configuration != "" {
		credentialFakeRefuse(w, 409, "credential_in_use", fmt.Sprintf("the credential is bound to 1 configuration(s); unbind it from %s first", configuration))
		return
	}
	delete(f.credentials, credential.id)
	if f.loseDeletes > 0 {
		f.loseDeletes--
		w.WriteHeader(502)
		return
	}
	credentialFakeAnswer(w, 200, map[string]any{"success": true, "error": nil, "message": "Credential deleted"})
}

func (f *credentialFake) verify(w http.ResponseWriter, r *http.Request) {
	credential := f.find(w, r)
	if credential == nil {
		return
	}
	if credential.status == "suspended" || credential.status == "revoked" {
		credentialFakeRefuse(w, 409, "credential_not_verifiable", "the credential is "+credential.status)
		return
	}
	if f.brokenVerifications > 0 {
		f.brokenVerifications--
		credentialFakeRefuse(w, 503, "unavailable", "Try again later")
		return
	}
	f.check(credential, false)
	credentialFakeAnswer(w, 200, credential.json())
}

// change edits the only credential as somebody does in Subimage.
func (f *credentialFake) change(edit func(*credentialFakeItem)) func() {
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.credentials) != 1 {
			f.t.Fatalf("the tenant has %d credentials, want 1", len(f.credentials))
		}
		for _, credential := range f.credentials {
			credential.revision++
			edit(credential)
		}
	}
}

// set changes how the fake behaves.
func (f *credentialFake) set(change func()) func() {
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		change()
	}
}
