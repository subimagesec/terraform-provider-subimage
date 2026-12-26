package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const customRuleAddress = "subimage_custom_rule.test"

func TestCustomRuleLifecycle(t *testing.T) {
	fake := newCustomRuleAPI(t)
	full := customRuleConfig(`
		tags                         = ["zebra", "aws"]
		references                   = [{ title = "Guide", url = "https://example.com/guide" }]
		allow_community_contribution = true
	`, `
		identity_fields = ["name", "id"]
		display_field   = "name"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{
			Config: full,
			Check: func(*terraform.State) error {
				rule := fake.rule("test-rule")
				if !slices.Equal(rule.Tags, []string{"aws", "zebra"}) || !rule.AllowCommunityContribution || len(rule.References) != 1 {
					return fmt.Errorf("the API holds %+v", rule)
				}
				return nil
			},
		},
		resource.TestStep{ResourceName: customRuleAddress, ImportState: true, ImportStateId: "test-rule", ImportStateVerify: true},
		// Fails if the plan after the import holds a change.
		resource.TestStep{Config: full, ResourceName: customRuleAddress, ImportState: true, ImportStateId: "test-rule", ImportStateKind: resource.ImportBlockWithID},
		// Every optional setting goes back to its default when it's removed.
		resource.TestStep{
			Config:           strings.Replace(customRuleConfig("", ""), "Test rule", "New name", 1),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionUpdate),
			Check: func(*terraform.State) error {
				rule := fake.rule("test-rule")
				if rule.Name != "New name" || len(rule.Tags)+len(rule.References) != 0 || rule.AllowCommunityContribution ||
					!rule.Facts[0].IdentityFields.IsNull() || !rule.Facts[0].DisplayField.IsNull() {
					return fmt.Errorf("the API holds %+v", rule)
				}
				return nil
			},
		},
		resource.TestStep{ResourceName: customRuleAddress, ImportState: true, ImportStateId: "test-rule", ImportStateVerify: true},
		resource.TestStep{
			Config:           strings.Replace(customRuleConfig("", ""), "test-rule", "other-rule", 1),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionDestroyBeforeCreate),
		},
	)

	if len(fake.rules) != 0 {
		t.Errorf("destroy left %v", fake.rules)
	}
}

func TestCustomRuleExampleInTheDocs(t *testing.T) {
	example, err := os.ReadFile("../../examples/resources/subimage_custom_rule/resource.tf")
	if err != nil {
		t.Fatal(err)
	}
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: string(example)},
		resource.TestStep{ResourceName: "subimage_custom_rule.public_s3_buckets", ImportState: true, ImportStateId: "public-s3-buckets", ImportStateVerify: true},
	)
}

func TestCustomRuleChangedOutsideTerraform(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRuleConfig("", "")},
		resource.TestStep{
			PreConfig:        func() { fake.rename("test-rule", "Changed in the UI") },
			Config:           customRuleConfig("", ""),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionUpdate),
			Check:            resource.TestCheckResourceAttr(customRuleAddress, "name", "Test rule"),
		},
		resource.TestStep{
			PreConfig:        func() { fake.remove("test-rule") },
			Config:           customRuleConfig("", ""),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionCreate),
		},
		resource.TestStep{
			Config:  customRuleConfig("", ""),
			Destroy: true,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				afterPlan(func() { fake.remove("test-rule") }),
			}},
		},
	)
}

func TestCustomRuleThatTheServerStoresInAnotherOrder(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRuleConfig(`tags = ["a", "b"]`, `identity_fields = ["id", "name"]`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() {
				fake.change("test-rule", func(rule *api.CustomRuleResponse) {
					rule.Tags = []string{"b", "Custom", "a"}
					rule.Facts[0].IdentityFields = nullable.NewNullableWithValue([]string{"name", "id"})
				})
			},
			Config:           config,
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop),
		},
		// The order isn't a change that an update must protect.
		resource.TestStep{Config: strings.Replace(config, "Test rule", "New name", 1)},
	)
}

func TestCustomRuleChangedAfterThePlan(t *testing.T) {
	fake := newCustomRuleAPI(t)
	renamed := strings.Replace(customRuleConfig("", ""), "Test rule", "New name", 1)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRuleConfig("", "")},
		resource.TestStep{
			Config: renamed,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				afterPlan(func() { fake.rename("test-rule", "Changed in the UI") }),
			}},
			ExpectError: regexp.MustCompile("changed after the plan"),
		},
		resource.TestStep{
			PreConfig: func() {
				if got := fake.rule("test-rule").Name; got != "Changed in the UI" {
					t.Errorf("the rule is named %q, so somebody's change was overwritten", got)
				}
			},
			Config: renamed,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				afterPlan(func() { fake.remove("test-rule") }),
			}},
			ExpectError: regexp.MustCompile("deleted after the plan"),
		},
	)
}

func TestCustomRuleLostAnswerToACreate(t *testing.T) {
	config := customRuleConfig(`tags = ["b", "a"]`, `identity_fields = ["name", "id"]`)

	t.Run("the rule was created", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		fake.onCreate = func(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
			fake.save(rule)
			return hangUp(w)
		}
		runCustomRuleTest(t, fake, resource.TestStep{Config: config})
		if fake.creates != 1 {
			t.Errorf("sent %d creates, want 1", fake.creates)
		}
	})
	t.Run("the rule was not created", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		fake.onCreate = func(w http.ResponseWriter, _ api.CustomRuleRequest) bool {
			fake.onCreate = nil
			return hangUp(w)
		}
		runCustomRuleTest(t, fake,
			resource.TestStep{Config: config, ExpectError: regexp.MustCompile("(?s)Can't tell whether.*terraform apply again")},
			resource.TestStep{Config: config},
		)
	})
	t.Run("somebody else took the ID", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		fake.onCreate = func(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
			rule.Name = "Somebody else's rule"
			fake.save(rule)
			return hangUp(w)
		}
		runCustomRuleTest(t, fake, resource.TestStep{Config: config, ExpectError: regexp.MustCompile("(?s)is taken.*import")})
		if got := fake.rule("test-rule").Name; got != "Somebody else's rule" {
			t.Errorf("the other rule is now %q", got)
		}
	})
}

func TestCustomRuleIDIsTaken(t *testing.T) {
	t.Run("before the create", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		runCustomRuleTest(t, fake,
			resource.TestStep{Config: strings.ReplaceAll(customRuleConfig("", ""), `"test"`, `"first"`)},
			// The same settings, so that only the ID says that it's another item.
			resource.TestStep{
				Config: customRuleConfig("", "") + strings.ReplaceAll(customRuleConfig("", ""), `"test"`, `"first"`),
				// Terraform wraps long lines.
				ExpectError: regexp.MustCompile(`(?s)is taken.*import`),
			},
		)
		if fake.creates != 1 {
			t.Errorf("sent %d creates, want 1", fake.creates)
		}
	})
	t.Run("during the create", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		fake.onCreate = func(_ http.ResponseWriter, rule api.CustomRuleRequest) bool {
			fake.save(rule)
			return false
		}
		runCustomRuleTest(t, fake, resource.TestStep{Config: customRuleConfig("", ""), ExpectError: regexp.MustCompile(`(?s)is taken.*import`)})
		if len(fake.rules) != 1 {
			t.Error("somebody else's rule was deleted")
		}
	})
	t.Run("when the ID changes", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		moved := strings.Replace(customRuleConfig("", ""), "test-rule", "other-rule", 1)
		runCustomRuleTest(t, fake,
			resource.TestStep{Config: customRuleConfig("", "")},
			resource.TestStep{
				PreConfig: func() {
					other := fake.rule("test-rule")
					other.Id = "other-rule"
					fake.add(other)
				},
				Config: moved,
				// The plan has to stop. An apply would delete the managed rule first.
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)is taken.*import`),
			},
			resource.TestStep{
				Config: customRuleConfig("", ""), ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop),
			},
			// An ID that only the apply knows can't be checked in the plan.
			resource.TestStep{
				PreConfig: func() { fake.remove("other-rule") },
				Config: `resource "terraform_data" "id" { input = "other-rule" }` +
					strings.Replace(customRuleConfig("", ""), `"test-rule"`, "terraform_data.id.output", 1),
				Check: resource.TestCheckResourceAttr(customRuleAddress, "id", "other-rule"),
			},
		)
	})
	t.Run("by a built-in rule when the ID changes", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		runCustomRuleTest(t, fake,
			resource.TestStep{Config: customRuleConfig("", "")},
			resource.TestStep{
				Config: strings.Replace(customRuleConfig("", ""), "test-rule", "built-in-rule", 1), PlanOnly: true,
				ExpectError: regexp.MustCompile(`(?s)built-in\s+rule\s+with\s+the\s+ID.*another\s+ID`),
			},
			// The plan can't see a built-in rule that is off. The advice in the docs keeps
			// the old rule.
			resource.TestStep{
				Config:      strings.Replace(customRuleConfig("lifecycle { create_before_destroy = true }", ""), "test-rule", "built-in-rule-that-is-off", 1),
				ExpectError: regexp.MustCompile(`conflicts\s+with\s+a\s+standard`),
			},
			resource.TestStep{Config: customRuleConfig("", ""), ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop)},
		)
	})
	t.Run("by a built-in rule", func(t *testing.T) {
		fake := newCustomRuleAPI(t)
		runCustomRuleTest(t, fake, resource.TestStep{
			Config:      strings.Replace(customRuleConfig("", ""), "test-rule", "built-in-rule", 1),
			ExpectError: regexp.MustCompile(`(?s)conflicts\s+with\s+a\s+standard.*choose\s+a\s+different\s+ID`),
		})
	})
}

func TestCustomRuleThatTheAPIRefuses(t *testing.T) {
	broken := resource.TestStep{Config: strings.ReplaceAll(customRuleConfig("", ""), " LIMIT 10", "")}

	for name, steps := range map[string][]resource.TestStep{
		"create": {broken},
		"update": {{Config: customRuleConfig("", "")}, broken},
	} {
		t.Run(name, func(t *testing.T) {
			var refusal string
			setCustomRuleTenant(t, newCustomRuleAPI(t))
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: customRuleProvider,
				Steps:                    steps,
				ErrorCheck: func(err error) error {
					refusal = err.Error()
					return nil
				},
			})
			if !strings.Contains(refusal, "LIMIT clause") || strings.Contains(refusal, "example-bucket") {
				t.Errorf("the error must give the reason, and none of the tenant's assets: %s", refusal)
			}
			if !strings.Contains(refusal, "Can't "+name) {
				t.Errorf("the error must say that the %s didn't happen: %s", name, refusal)
			}
		})
	}
}

func TestCustomRuleFailedOnTheServer(t *testing.T) {
	fake := newCustomRuleAPI(t)
	renamed := strings.Replace(customRuleConfig("", ""), "Test rule", "New name", 1)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRuleConfig("", "")},
		resource.TestStep{
			PreConfig: func() {
				fake.onUpdate = func(w http.ResponseWriter, rule api.CustomRuleRequest) {
					fake.save(rule)
					refuseCustomRule(w, 500, "internal_error", "Something went wrong")
				}
			},
			Config:      renamed,
			ExpectError: regexp.MustCompile(`(?s)may\s+have\s+saved\s+the\s+change.*terraform\s+plan`),
		},
		// The advice is right: the next plan sees that nothing is left to change.
		resource.TestStep{
			PreConfig:        func() { fake.onUpdate = nil },
			Config:           renamed,
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCustomRuleFactIDs(t *testing.T) {
	config := func(first, second string) string {
		return regexp.MustCompile(`(?s)facts = \[(\{.*?\})\]`).ReplaceAllStringFunc(customRuleConfig("", ""), func(facts string) string {
			fact := strings.TrimSuffix(strings.TrimPrefix(facts, "facts = ["), "]")
			return "facts = [" + strings.Replace(fact, `"test-rule-0"`, first, 1) + "," + strings.Replace(fact, `"test-rule-0"`, second, 1) + "]"
		})
	}
	later := `resource "terraform_data" "id" { input = "test-rule-0" }`

	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{
			Config: config(`"test-rule-0"`, `"test-rule-0"`), PlanOnly: true,
			ExpectError: regexp.MustCompile(`(?s)Two facts have the same ID.*facts\[0\] and facts\[1\]`),
		},
		// The plan can't compare an ID that it doesn't know, and the apply can.
		resource.TestStep{
			Config: later + config("terraform_data.id.output", "terraform_data.id.output"), PlanOnly: true, ExpectNonEmptyPlan: true,
		},
		resource.TestStep{
			Config:      later + config(`"test-rule-0"`, "terraform_data.id.output"),
			ExpectError: regexp.MustCompile("Two facts have the same ID"),
		},
		resource.TestStep{Config: config(`"test-rule-0"`, `"test-rule-1"`)},
	)
}

func TestCustomRuleInAnotherTenant(t *testing.T) {
	first, second := newCustomRuleAPI(t), newCustomRuleAPI(t)

	runCustomRuleTest(t, first,
		resource.TestStep{Config: customRuleConfig("", "")},
		resource.TestStep{
			PreConfig:   func() { t.Setenv("SUBIMAGE_ENDPOINT", second.URL) },
			Config:      customRuleConfig("", ""),
			ExpectError: regexp.MustCompile("belongs to another tenant"),
		},
		resource.TestStep{
			PreConfig:        func() { t.Setenv("SUBIMAGE_ENDPOINT", first.URL) },
			Config:           customRuleConfig("", ""),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop),
		},
	)
	if second.creates != 0 {
		t.Error("the rule was created again in the other tenant")
	}
}

func TestCustomRuleInAnOldTenant(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.old = true

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRuleConfig("", ""), PlanOnly: true, ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/findings/custom-rules`)},
		resource.TestStep{PreConfig: func() { fake.old = false }, Config: customRuleConfig("", "")},
		// Without its block, only the read checks the version. It must not report that
		// the rule is gone.
		resource.TestStep{
			PreConfig:   func() { fake.old = true },
			Config:      `provider "subimage" {}`,
			ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/findings/custom-rules`),
		},
		// The state still has the rule.
		resource.TestStep{
			PreConfig:        func() { fake.old = false },
			Config:           customRuleConfig("", ""),
			ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCustomRuleSettingsThatTheAPIWouldRewrite(t *testing.T) {
	for name, test := range map[string]struct{ config, want string }{
		"reserved tag":         {customRuleConfig(`tags = ["Custom"]`, ""), "(?i)none of"},
		"tag with a space":     {customRuleConfig(`tags = ["aws "]`, ""), "start or end with a space"},
		"empty tag":            {customRuleConfig(`tags = [""]`, ""), "can't be empty"},
		"no identity fields":   {customRuleConfig("", `identity_fields = []`), "at least 1"},
		"empty display field":  {customRuleConfig("", `display_field = ""`), "at least 1"},
		"slash in the ID":      {strings.Replace(customRuleConfig("", ""), "test-rule", "a/b", 1), "can't contain a slash"},
		"ID that goes up":      {strings.Replace(customRuleConfig("", ""), "test-rule", "..", 1), "consist only of dots"},
		"label with a space":   {strings.Replace(customRuleConfig("", ""), `asset_label         = "AWSS3Bucket"`, `asset_label = "S3 bucket"`, 1), "must start with a letter"},
		"a rule without facts": {regexp.MustCompile(`(?s)facts = \[.*\]`).ReplaceAllString(customRuleConfig("", ""), "facts = []"), "at least 1"},
	} {
		t.Run(name, func(t *testing.T) {
			runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{Config: test.config, PlanOnly: true, ExpectError: regexp.MustCompile(test.want)})
		})
	}
}

func TestCustomRuleImportOfABadID(t *testing.T) {
	for id, want := range map[string]string{"..": "Not the ID of a custom rule", "missing": "non-existent remote object"} {
		runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
			Config: customRuleConfig("", ""), ResourceName: customRuleAddress, ImportState: true, ImportStateId: id, ExpectError: regexp.MustCompile(want),
		})
	}
}

// TestAccCustomRule needs TF_ACC=1 and the SUBIMAGE_ environment variables of a
// test tenant. The tenant doesn't need any data.
func TestAccCustomRule(t *testing.T) {
	id := "tf-acc-" + acctest.RandString(10)
	config := func(extra, factExtra string) string {
		return strings.ReplaceAll(customRuleConfig(extra, factExtra), "test-rule", id)
	}
	full := config(`tags = ["zebra", "aws"]`, `identity_fields = ["name", "id"]`)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: customRuleProvider,
		Steps: []resource.TestStep{
			{Config: full},
			{ResourceName: customRuleAddress, ImportState: true, ImportStateId: id, ImportStateVerify: true},
			{Config: strings.Replace(config("", ""), "Test rule", "New name", 1), ConfigPlanChecks: expectCustomRuleAction(plancheck.ResourceActionUpdate)},
			{ResourceName: customRuleAddress, ImportState: true, ImportStateId: id, ImportStateVerify: true},
		},
	})
}

var customRuleProvider = map[string]func() (tfprotov6.ProviderServer, error){
	"subimage": providerserver.NewProtocol6WithError(New("test")()),
}

func runCustomRuleTest(t *testing.T, fake *customRuleAPI, steps ...resource.TestStep) {
	t.Helper()
	setCustomRuleTenant(t, fake)
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: customRuleProvider, Steps: steps})
}

func setCustomRuleTenant(t *testing.T, fake *customRuleAPI) {
	t.Helper()
	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "client_example")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
}

func customRuleConfig(extra, factExtra string) string {
	return fmt.Sprintf(`
		resource "subimage_custom_rule" "test" {
			id          = "test-rule"
			name        = "Test rule"
			description = "Finds test buckets."
			facts = [{
				id                  = "test-rule-0"
				name                = "Test bucket"
				description         = "A bucket with an invented name."
				cypher_query        = "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b.id AS id, b.name AS name LIMIT 10"
				cypher_visual_query = "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b LIMIT 10"
				asset_label         = "AWSS3Bucket"
				asset_id_field      = "id"
				%s
			}]
			%s
		}
	`, factExtra, extra)
}

func expectCustomRuleAction(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(customRuleAddress, action)}}
}

// afterPlan runs between the plan of a step and its apply.
type afterPlan func()

func (f afterPlan) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	f()
}

// customRuleAPI is a tenant that keeps custom rules in memory. It answers as the
// Subimage API does, including what it rewrites and what it refuses.
type customRuleAPI struct {
	*httptest.Server

	mu      sync.Mutex
	rules   map[string]api.CustomRuleResponse
	creates int

	// old answers as a version of Subimage without this API.
	old bool
	// onCreate runs before a create is handled, and returns whether it answered.
	onCreate func(http.ResponseWriter, api.CustomRuleRequest) bool
	// onUpdate answers an update instead of the API.
	onUpdate func(http.ResponseWriter, api.CustomRuleRequest)
}

func newCustomRuleAPI(t *testing.T) *customRuleAPI {
	t.Helper()
	fake := &customRuleAPI{rules: map[string]api.CustomRuleResponse{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		answerCustomRule(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	// Subimage answers in plain text for a route that it doesn't have. That includes
	// a list of custom rules.
	mux.HandleFunc("/", http.NotFound)
	mux.HandleFunc("POST "+customRulesPath, fake.create)
	mux.HandleFunc(customRulesPath+"/{id}", fake.item)
	// This also finds built-in rules, but only those that are on.
	mux.HandleFunc("GET /api/findings/details/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if _, custom := fake.rules[id]; !custom && id != "built-in-rule" {
			refuseCustomRule(w, 404, "not_found", "Rule "+id+" not found")
			return
		}
		answerCustomRule(w, 200, map[string]any{"id": id})
	})
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.old && strings.HasPrefix(r.URL.Path, customRulesPath) {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(fake.Close)
	return fake
}

func (f *customRuleAPI) create(w http.ResponseWriter, r *http.Request) {
	f.creates++
	rule, ok := readCustomRule(w, r)
	if !ok || f.onCreate != nil && f.onCreate(w, rule) {
		return
	}
	if strings.HasPrefix(rule.Id, "built-in-rule") {
		refuseCustomRule(w, 409, "custom_rule_conflict", "Rule ID '"+rule.Id+"' conflicts with a standard Cartography rule. Please choose a different ID.")
		return
	}
	if !canSaveCustomRule(w, rule) {
		return
	}
	if _, taken := f.rules[rule.Id]; taken {
		refuseCustomRule(w, 409, "custom_rule_conflict", "Custom rule with id '"+rule.Id+"' already exists")
		return
	}
	answerCustomRule(w, 201, f.save(rule))
}

func (f *customRuleAPI) item(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var request api.CustomRuleRequest
	if r.Method == http.MethodPut {
		var ok bool
		if request, ok = readCustomRule(w, r); !ok {
			return
		}
	}
	rule, found := f.rules[id]
	if !found {
		refuseCustomRule(w, 404, "not_found", "Custom rule '"+id+"' not found")
		return
	}
	switch r.Method {
	case http.MethodPut:
		if f.onUpdate != nil {
			f.onUpdate(w, request)
			return
		}
		if request.Id != id {
			refuseCustomRule(w, 400, "bad_request", "Cannot modify rule ID.")
			return
		}
		if !canSaveCustomRule(w, request) {
			return
		}
		rule = f.save(request)
	case http.MethodDelete:
		delete(f.rules, id)
		answerCustomRule(w, 200, map[string]any{"id": id, "status": "deleted", "findings_deleted": 0})
		return
	}
	answerCustomRule(w, 200, rule)
}

// save stores a rule with the changes that the API makes to it.
func (f *customRuleAPI) save(request api.CustomRuleRequest) api.CustomRuleResponse {
	rule := api.CustomRuleResponse{
		Id: request.Id, Name: request.Name, Description: request.Description,
		Tags: []string{}, References: []api.CustomReferenceResponse{}, Version: f.rules[request.Id].Version + 1,
		AllowCommunityContribution: request.AllowCommunityContribution != nil && *request.AllowCommunityContribution,
		CreatedBy:                  api.UserRef{Id: "client_example"},
	}
	if request.Tags != nil {
		for _, tag := range *request.Tags {
			tag = strings.TrimSpace(tag)
			if tag != "" && !strings.EqualFold(tag, "custom") && !slices.Contains(rule.Tags, tag) {
				rule.Tags = append(rule.Tags, tag)
			}
		}
	}
	if request.References != nil {
		for _, reference := range *request.References {
			rule.References = append(rule.References, api.CustomReferenceResponse(reference))
		}
	}
	for _, fact := range request.Facts {
		saved := api.CustomFactResponse{
			Id: fact.Id, Name: fact.Name, Description: fact.Description, Module: "AWS",
			CypherQuery: fact.CypherQuery, CypherVisualQuery: fact.CypherVisualQuery,
			AssetLabel: fact.AssetLabel, AssetIdField: fact.AssetIdField,
			IdentityFields: nullable.NewNullNullable[[]string](), DisplayField: nullable.NewNullNullable[string](),
			EffectiveIdentityFields: []string{"id", "name"},
		}
		if fields, err := fact.IdentityFields.Get(); err == nil && len(fields) > 0 {
			slices.Sort(fields)
			saved.IdentityFields, saved.EffectiveIdentityFields = nullable.NewNullableWithValue(fields), fields
		}
		if field, err := fact.DisplayField.Get(); err == nil && field != "" {
			saved.DisplayField = nullable.NewNullableWithValue(field)
		}
		rule.Facts = append(rule.Facts, saved)
	}
	f.rules[rule.Id] = rule
	return rule
}

func (f *customRuleAPI) rule(id string) api.CustomRuleResponse {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rules[id]
}

func (f *customRuleAPI) change(id string, edit func(*api.CustomRuleResponse)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rule := f.rules[id]
	edit(&rule)
	f.rules[id] = rule
}

func (f *customRuleAPI) add(rule api.CustomRuleResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules[rule.Id] = rule
}

func (f *customRuleAPI) rename(id, name string) {
	f.change(id, func(rule *api.CustomRuleResponse) { rule.Name = name })
}

func (f *customRuleAPI) remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rules, id)
}

// readCustomRule refuses unknown and null settings, as the API does.
func readCustomRule(w http.ResponseWriter, r *http.Request) (api.CustomRuleRequest, bool) {
	var rule api.CustomRuleRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rule); err != nil || rule.Tags == nil || rule.References == nil || len(rule.Facts) == 0 {
		refuseCustomRule(w, 422, "invalid_input", "Request validation failed")
		return rule, false
	}
	return rule, true
}

// canSaveCustomRule refuses a query without a limit. The details of a real refusal
// can hold assets of the tenant.
func canSaveCustomRule(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
	for _, fact := range rule.Facts {
		if !strings.Contains(fact.CypherQuery, "LIMIT") {
			answerCustomRule(w, 422, map[string]any{
				"success": false, "error": "custom_rule_test_failed",
				"message": "The rule would fail in the findings sync, so it was not saved: Cypher query must include a LIMIT clause.",
				"details": map[string]any{"test_run": map[string]any{"facts": []any{
					map[string]any{"sample": []any{map[string]any{"asset_id": "arn:aws:s3:::example-bucket"}}},
				}}},
			})
			return false
		}
	}
	return true
}

func refuseCustomRule(w http.ResponseWriter, status int, code, message string) {
	answerCustomRule(w, status, map[string]any{"success": false, "error": code, "message": message, "details": nil})
}

func answerCustomRule(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// hangUp ends the connection without an answer.
func hangUp(w http.ResponseWriter) bool {
	connection, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(err)
	}
	_ = connection.Close()
	return true
}
