package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const ruleAddress = "subimage_custom_rule.test"

func providerFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"subimage": providerserver.NewProtocol6WithError(New("test")()),
	}
}

func TestAccCustomRuleLifecycle(t *testing.T) {
	api := newRuleAPI(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(), CheckDestroy: api.checkDestroyed,
		Steps: []resource.TestStep{
			{Config: ruleConfig(api.URL, "example", false), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(ruleAddress, "id", "example"),
				resource.TestCheckResourceAttr(ruleAddress, "name", "Example"),
				resource.TestCheckResourceAttr(ruleAddress, "version", "1"),
				resource.TestCheckResourceAttr(ruleAddress, "tags.#", "0"),
				resource.TestCheckResourceAttr(ruleAddress, "references.#", "0"),
				resource.TestCheckResourceAttr(ruleAddress, "allow_community_contribution", "false"),
				resource.TestCheckResourceAttr(ruleAddress, "facts.0.asset_id_field", "id"),
			)},
			{ResourceName: ruleAddress, ImportState: true, ImportStateVerify: true},
			{Config: ruleConfig(api.URL, "example", false), PlanOnly: true},
			{Config: ruleConfig(api.URL, "example", true), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(ruleAddress, "version", "2"),
				resource.TestCheckResourceAttr(ruleAddress, "name", "Updated example"),
				resource.TestCheckResourceAttr(ruleAddress, "tags.#", "2"),
				resource.TestCheckResourceAttr(ruleAddress, "references.0.url", "https://example.com/security"),
				resource.TestCheckResourceAttr(ruleAddress, "allow_community_contribution", "true"),
			)},
			{ResourceName: ruleAddress, ImportState: true, ImportStateVerify: true},
			{Config: ruleConfig(api.URL, "example", false), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(ruleAddress, "version", "3"),
				resource.TestCheckResourceAttr(ruleAddress, "tags.#", "0"),
				resource.TestCheckResourceAttr(ruleAddress, "references.#", "0"),
				resource.TestCheckResourceAttr(ruleAddress, "allow_community_contribution", "false"),
			)},
			{Config: ruleConfig(api.URL, "replacement", false), ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(ruleAddress, plancheck.ResourceActionDestroyBeforeCreate)},
			}, Check: resource.TestCheckResourceAttr(ruleAddress, "id", "replacement")},
		},
	})
}

func TestAccCustomRuleDriftAndDeletion(t *testing.T) {
	api := newRuleAPI(t)
	config := ruleConfig(api.URL, "example", false)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(), CheckDestroy: api.checkDestroyed,
		Steps: []resource.TestStep{
			{Config: config},
			{Config: config, PreConfig: func() {
				api.mu.Lock()
				defer api.mu.Unlock()
				api.rules["example"]["name"] = "Changed outside Terraform"
			}, ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(ruleAddress, plancheck.ResourceActionUpdate)},
			}, Check: resource.TestCheckResourceAttr(ruleAddress, "name", "Example")},
			{Config: config, PreConfig: func() {
				api.mu.Lock()
				defer api.mu.Unlock()
				delete(api.rules, "example")
			}, ConfigPlanChecks: resource.ConfigPlanChecks{
				PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(ruleAddress, plancheck.ResourceActionCreate)},
			}},
			{Config: config, Destroy: true, PreConfig: func() {
				api.mu.Lock()
				defer api.mu.Unlock()
				api.deleteGone = true
			}},
		},
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.writes["POST"] != 2 || api.writes["PUT"] != 1 {
		t.Fatalf("unexpected lifecycle: %v", api.writes)
	}
}

func TestAccCustomRuleReadFailurePreservesState(t *testing.T) {
	api := newRuleAPI(t)
	config := ruleConfig(api.URL, "example", false)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(), CheckDestroy: api.checkDestroyed,
		Steps: []resource.TestStep{
			{Config: config},
			{Config: config, PlanOnly: true, ExpectError: regexp.MustCompile("HTTP 403"), PreConfig: func() {
				api.mu.Lock()
				defer api.mu.Unlock()
				api.readStatus = 403
			}},
			{Config: config, PreConfig: func() {
				api.mu.Lock()
				defer api.mu.Unlock()
				api.readStatus = 0
			}},
		},
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.writes["POST"] != 1 {
		t.Fatal("failed read caused recreation")
	}
}

func TestAccCustomRuleConflictDoesNotAdopt(t *testing.T) {
	api := newRuleAPI(t)
	api.rules["example"] = map[string]any{"id": "example", "name": "Existing rule"}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps:                    []resource.TestStep{{Config: ruleConfig(api.URL, "example", false), ExpectError: regexp.MustCompile("HTTP 409")}},
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.rules["example"]["name"] != "Existing rule" || api.writes["DELETE"] != 0 || api.writes["PUT"] != 0 {
		t.Fatal("create conflict adopted or changed an existing rule")
	}
}

func TestAccCustomRuleWriteFailurePreservesState(t *testing.T) {
	for _, method := range []string{"PUT", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			api := newRuleAPI(t)
			original := ruleConfig(api.URL, "example", false)
			resource.Test(t, resource.TestCase{
				ProtoV6ProviderFactories: providerFactories(), CheckDestroy: api.checkDestroyed,
				Steps: []resource.TestStep{
					{Config: original},
					{Config: ruleConfig(api.URL, "example", true), Destroy: method == "DELETE", ExpectError: regexp.MustCompile("HTTP 500"), PreConfig: func() {
						api.mu.Lock()
						defer api.mu.Unlock()
						api.failMethod = method
					}},
					{Config: original, PreConfig: func() {
						api.mu.Lock()
						defer api.mu.Unlock()
						if api.writes[method] != 1 || api.rules["example"]["name"] != "Example" {
							t.Error("failed write was replayed or changed the rule")
						}
						api.failMethod = ""
					}, ConfigPlanChecks: resource.ConfigPlanChecks{
						PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(ruleAddress, plancheck.ResourceActionNoop)},
					}},
				},
			})
		})
	}
}

func TestAccCustomRuleValidation(t *testing.T) {
	api := newRuleAPI(t)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: providerFactories(),
		Steps:                    []resource.TestStep{{Config: ruleConfig(api.URL, "invalid/id", false), ExpectError: regexp.MustCompile("must not contain")}},
	})
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.exchanges != 0 || len(api.writes) != 0 {
		t.Fatal("invalid configuration reached the API")
	}
}

func ruleConfig(baseURL, id string, updated bool) string {
	name, factName, optional := "Example", "Buckets", ""
	if updated {
		name, factName = "Updated example", "Updated buckets"
		optional = `
  tags = ["security", "terraform"]
  references = [{ title = "Example guidance", url = "https://example.com/security" }]
  allow_community_contribution = true`
	}
	return fmt.Sprintf(`
provider "subimage" {
  base_url = %q
  auth_url = %q
  client_id = "synthetic-client"
  client_secret = "synthetic-secret"
}
resource "subimage_custom_rule" "test" {
  id = %q
  name = %q
  description = "Synthetic security rule"
  facts = [{
    id = "bucket-fact"
    name = %q
    description = "Synthetic bucket inventory"
    module = "AWS"
    cypher_query = "MATCH (n:S3Bucket) RETURN n.id AS id"
    cypher_visual_query = "MATCH (n:S3Bucket) RETURN n"
    asset_label = "S3Bucket"
    asset_id_field = "id"
  }]
  output_fields = [{ name = "id", type = "string" }]
  %s
}
`, baseURL, baseURL, id, name, factName, optional)
}

type ruleAPI struct {
	*httptest.Server
	t          *testing.T
	mu         sync.Mutex
	rules      map[string]map[string]any
	writes     map[string]int
	exchanges  int
	readStatus int
	failMethod string
	deleteGone bool
	tick       int
}

func newRuleAPI(t *testing.T) *ruleAPI {
	t.Helper()
	api := &ruleAPI{t: t, rules: map[string]map[string]any{}, writes: map[string]int{}}
	api.Server = httptest.NewServer(http.HandlerFunc(api.serveHTTP))
	t.Cleanup(api.Close)
	return api
}

func (a *ruleAPI) checkDestroyed(*terraform.State) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.rules) != 0 {
		return fmt.Errorf("custom rules remain after destroy")
	}
	return nil
}

func (a *ruleAPI) serveHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/oauth2/token" {
		if err := r.ParseForm(); err != nil {
			a.t.Error(err)
		}
		if r.Method != "POST" || r.Form.Get("client_id") != "synthetic-client" || r.Form.Get("client_secret") != "synthetic-secret" || r.Form.Get("grant_type") != "client_credentials" {
			a.t.Error("incorrect M2M authentication")
			w.WriteHeader(401)
			return
		}
		a.exchanges++
		fmt.Fprint(w, `{"access_token":"synthetic-token","token_type":"Bearer","expires_in":3600}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer synthetic-token" {
		a.t.Error("missing API authentication")
		w.WriteHeader(401)
		return
	}
	const root = "/api/findings/custom-rule"
	if r.URL.Path != root && !strings.HasPrefix(r.URL.Path, root+"/") {
		a.t.Error("unexpected API path")
		w.WriteHeader(404)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, root+"/")
	if r.Method == "GET" {
		if a.readStatus != 0 {
			w.WriteHeader(a.readStatus)
			return
		}
		if rule, ok := a.rules[id]; ok {
			_ = json.NewEncoder(w).Encode(rule)
		} else {
			w.WriteHeader(404)
		}
		return
	}
	a.writes[r.Method]++
	if r.Method == a.failMethod {
		w.WriteHeader(500)
		return
	}
	if r.Method == "DELETE" {
		_, exists := a.rules[id]
		delete(a.rules, id)
		if !exists || a.deleteGone {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "status": "deleted", "findings_deleted": 0})
		return
	}
	if r.Method != "POST" && r.Method != "PUT" {
		w.WriteHeader(405)
		return
	}
	var input map[string]any
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		a.t.Error(err)
		w.WriteHeader(422)
		return
	}
	for _, field := range []string{"id", "name", "description", "facts", "output_fields", "tags", "references", "allow_community_contribution"} {
		if value, ok := input[field]; !ok || value == nil {
			a.t.Errorf("missing API input field %s", field)
			w.WriteHeader(422)
			return
		}
	}
	if len(input) != 8 {
		a.t.Error("request contained server-managed or unexpected fields")
		w.WriteHeader(422)
		return
	}
	if r.Method == "POST" {
		id, _ = input["id"].(string)
	}
	if id == "" || input["id"] != id {
		w.WriteHeader(400)
		return
	}
	existing, exists := a.rules[id]
	if r.Method == "POST" && exists {
		w.WriteHeader(409)
		return
	}
	if r.Method == "PUT" && !exists {
		w.WriteHeader(404)
		return
	}
	a.tick++
	now := time.Date(2026, 1, 1, 0, 0, a.tick, 0, time.UTC).Format(time.RFC3339)
	version, createdAt := 1, now
	if exists {
		version = existing["version"].(int)
		createdAt = existing["created_at"].(string)
		if !reflect.DeepEqual(existing["facts"], input["facts"]) {
			version++
		}
	}
	input["version"], input["created_at"] = version, createdAt
	input["updated_at"] = now
	input["created_by"] = map[string]any{"id": "synthetic-actor", "name": "Example"}
	a.rules[id] = input
	if r.Method == "POST" {
		w.WriteHeader(201)
	}
	_ = json.NewEncoder(w).Encode(input)
}
