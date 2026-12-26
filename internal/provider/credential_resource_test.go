package provider

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

const testCredential = "subimage_credential.test"

func credentialCode(arguments string) string {
	return "resource \"subimage_credential\" \"test\" {\n" + arguments + "\n}\n"
}

func credentialUnitTest(t *testing.T, fake *credentialFake, steps ...resource.TestStep) {
	t.Helper()
	shortenCredentialWaits(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: credentialProviders,
		Steps:                    steps,
		CheckDestroy: func(*terraform.State) error {
			if fake != nil && len(fake.credentials) > 0 {
				return fmt.Errorf("%d credentials are left", len(fake.credentials))
			}
			return nil
		},
	})
}

func credentialAction(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(testCredential, action)}}
}

func credentialAttribute(name string, value knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue(testCredential, tfjsonpath.New(name), value)
}

// only returns the one credential that the tenant has.
func (f *credentialFake) only() *credentialFakeItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, credential := range f.credentials {
		return credential
	}
	f.t.Fatal("the tenant has no credential")
	return nil
}

func (f *credentialFake) expect(what string, got func(*credentialFakeItem) any, want any) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := got(f.only()); !reflect.DeepEqual(got, want) {
			return fmt.Errorf("%s = %v, want %v", what, got, want)
		}
		return nil
	}
}

func credentialStateOf(name string) func(*credentialFakeItem) any {
	return func(credential *credentialFakeItem) any { return credential.state[name] }
}

func credentialSecretOf(credential *credentialFakeItem) any { return credential.secret }

func (f *credentialFake) expectRequests(name string, want int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := f.requests[name]; got != want {
			return fmt.Errorf("the provider sent %d requests to %s, want %d", got, name, want)
		}
		return nil
	}
}

func TestCredentialLifecycle(t *testing.T) {
	fake := newCredentialFake(t)
	sameChange, newChange := statecheck.CompareValue(compare.ValuesSame()), statecheck.CompareValue(compare.ValuesDiffer())
	changeID := tfjsonpath.New("change_id")
	credentialUnitTest(t, fake,
		// The server rewrites both lists. No step may show that as a change.
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "Example"
				settings = { account_ids = [" 123456789012", "123456789012"], management_account_ids = ["123456789012 "] }`),
			ConfigStateChecks: []statecheck.StateCheck{
				credentialAttribute("id", knownvalue.StringExact("cred_1")),
				credentialAttribute("tenant", knownvalue.StringExact(fake.URL)),
				credentialAttribute("status", knownvalue.StringExact("active")),
				sameChange.AddStateValue(testCredential, changeID),
			},
			Check: fake.expect("account_ids", credentialStateOf("account_ids"), []any{"123456789012"}),
		},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "Renamed"
				settings = { account_ids = [" 123456789012", "123456789012"], management_account_ids = ["123456789012 "] }`),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(testCredential, plancheck.ResourceActionUpdate),
				plancheck.ExpectKnownValue(testCredential, tfjsonpath.New("status"), knownvalue.StringExact("active")),
			}},
			ConfigStateChecks: []statecheck.StateCheck{
				sameChange.AddStateValue(testCredential, changeID),
				newChange.AddStateValue(testCredential, changeID),
			},
			Check: fake.expect("name", func(c *credentialFakeItem) any { return c.name }, any("Renamed")),
		},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["210987654321"] }`),
			ConfigPlanChecks:  credentialAction(plancheck.ResourceActionUpdate),
			ConfigStateChecks: []statecheck.StateCheck{newChange.AddStateValue(testCredential, changeID)},
			Check: resource.ComposeTestCheckFunc(
				fake.expect("name", func(c *credentialFakeItem) any { return c.name }, nil),
				fake.expect("account_ids", credentialStateOf("account_ids"), []any{"210987654321"}),
				fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{}),
			),
		},
		resource.TestStep{
			ResourceName: testCredential, ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"change_id"},
		},
		resource.TestStep{
			Config:           credentialCode(`type = "github.pat"` + "\n" + `secret_wo = "example-token"`),
			ConfigPlanChecks: credentialAction(plancheck.ResourceActionDestroyBeforeCreate),
		},
	)
}

func TestCredentialImportThenPlanIsEmpty(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("github.pat", "Example", map[string]any{
		"api_url": "https://api.github.com/graphql", "web_url": nil, "selected_orgs": []any{"example"}, "login": "example-user",
	}).secret = "existing"
	code := credentialCode(`
		type     = "github.pat"
		name     = "Example"
		settings = { api_url = "https://api.github.com/graphql", selected_orgs = ["example"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: code, ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true,
		},
		resource.TestStep{
			Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
			ConfigStateChecks: []statecheck.StateCheck{
				credentialAttribute("change_id", knownvalue.NotNull()),
				credentialAttribute("computed", knownvalue.ObjectExact(map[string]knownvalue.Check{"login": knownvalue.StringExact("example-user")})),
			},
			Check: resource.ComposeTestCheckFunc(
				fake.expect("secret", credentialSecretOf, any("existing")),
				fake.expectRequests("PATCH credentials/{id}", 0),
			),
		},
	)
}

// The first update after an import also records the settings that have their default.
func TestCredentialUpdateAfterAnImport(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "Example", map[string]any{"account_ids": []any{"123456789012"}, "management_account_ids": []any{}})
	code := func(name, more string) string {
		return credentialCode("type = \"aws.scan_role\"\nname = \"" + name + "\"\nsettings = { account_ids = [\"123456789012\"]" + more + " }")
	}
	const withDefault = ", management_account_ids = []"
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: code("Example", withDefault), ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true,
		},
		resource.TestStep{Config: code("Example", withDefault), ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop)},
		resource.TestStep{Config: code("Renamed", withDefault), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate)},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = []any{"111111111111"} }),
			Config:    code("Renamed", ""), Check: fake.expect("the setting", credentialStateOf("management_account_ids"), []any{}),
		},
		// The import is over, so a default that is new in the code is a change.
		resource.TestStep{Config: code("Renamed", withDefault), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate)},
	)
}

func TestCredentialChangedOutsideTerraform(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`
		type     = "aws.scan_role"
		settings = { account_ids = [" 123456789012"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		// The code doesn't have this setting, so Terraform leaves it alone.
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = []any{"210987654321"} }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) {
				c.state["account_ids"] = []any{"210987654321"}
				c.name = "Changed"
			}),
			Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("account_ids", credentialStateOf("account_ids"), []any{"123456789012"}),
				fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{"210987654321"}),
				fake.expect("name", func(c *credentialFakeItem) any { return c.name }, nil),
			),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { clear(fake.credentials) }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionCreate),
		},
	)
}

// Somebody changes a setting after the plan, and the apply doesn't send that setting.
// The next plan has to show the difference.
func TestCredentialChangedDuringTheApply(t *testing.T) {
	change := func(name string) func(*credentialFakeItem) {
		return func(c *credentialFakeItem) {
			c.revision++
			c.state[name] = []any{"999999999999"}
		}
	}
	code := func(name, account string) string {
		return credentialCode(fmt.Sprintf("type = \"aws.scan_role\"\nname = %q\nsettings = { account_ids = [%q], management_account_ids = [] }", name, account))
	}
	const one, two = "111111111111", "222222222222"
	created := []resource.TestStep{{Config: code("One", one)}}
	for name, test := range map[string]struct {
		before  []resource.TestStep
		during  func(*credentialFake)
		code    string
		setting string
		want    []any
	}{
		"a new name":               {created, func(f *credentialFake) { f.beforePatch = change("account_ids") }, code("Two", one), "account_ids", []any{one}},
		"another setting":          {created, func(f *credentialFake) { f.beforePatch = change("management_account_ids") }, code("One", two), "management_account_ids", []any{}},
		"the wait after a create":  {nil, func(f *credentialFake) { f.pollsLeft, f.whileVerifying = 1, change("account_ids") }, code("One", one), "account_ids", []any{one}},
		"the wait after an update": {created, func(f *credentialFake) { f.pollsLeft, f.whileVerifying = 1, change("account_ids") }, code("One", two), "account_ids", []any{two}},
		"the first update after an import": {
			[]resource.TestStep{{Config: code("One", one), ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true}},
			func(f *credentialFake) { f.beforePatch = change("management_account_ids") }, code("Two", one), "management_account_ids", []any{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			if len(test.before) > 0 && test.before[0].ImportState {
				fake.add("aws.scan_role", "One", map[string]any{"account_ids": []any{one}, "management_account_ids": []any{}})
			}
			credentialUnitTest(t, fake, append(test.before,
				resource.TestStep{PreConfig: fake.set(func() { test.during(fake) }), Config: test.code, ExpectNonEmptyPlan: true},
				resource.TestStep{
					Config: test.code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
					Check: fake.expect("the setting", credentialStateOf(test.setting), test.want),
				},
			)...)
		})
	}
}

// The code gets a setting that already has its value in Subimage. Terraform manages it
// from then on, also if the value is the default.
func TestCredentialAdoptsASetting(t *testing.T) {
	for name, test := range map[string]struct {
		value string
		saved []any
	}{
		"a value from Subimage": {`["210987654321"]`, []any{"210987654321"}},
		"the default":           {`[]`, []any{}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			code := func(more string) string {
				return credentialCode("type = \"aws.scan_role\"\nsettings = { account_ids = [\"123456789012\"]" + more + " }")
			}
			set := func(value []any) func() {
				return fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = value })
			}
			setting := credentialStateOf("management_account_ids")
			with := code(", management_account_ids = " + test.value)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: code("")},
				resource.TestStep{
					PreConfig: set(test.saved), Config: with, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
					Check: resource.ComposeTestCheckFunc(fake.expectRequests("PATCH credentials/{id}", 0), fake.expect("the setting", setting, test.saved)),
				},
				resource.TestStep{Config: with, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop)},
				// Somebody changes it, and it leaves the code before the next plan.
				resource.TestStep{PreConfig: set([]any{"111111111111"}), Config: code(""), Check: fake.expect("the setting", setting, []any{})},
			)
		})
	}
}

func TestCredentialConflict(t *testing.T) {
	fake := newCredentialFake(t)
	account := func(id string) string {
		return credentialCode(fmt.Sprintf("type = \"aws.scan_role\"\nsettings = { account_ids = [%q] }", id))
	}
	credentialUnitTest(t, fake,
		resource.TestStep{Config: account("111111111111")},
		// A verification raises the revision, and changes nothing that the user wrote.
		resource.TestStep{
			PreConfig: fake.set(func() { fake.beforePatch = func(c *credentialFakeItem) { c.revision++ } }),
			Config:    account("222222222222"),
			Check:     fake.expectRequests("PATCH credentials/{id}", 2),
		},
		resource.TestStep{
			PreConfig: fake.set(func() {
				fake.beforePatch = func(c *credentialFakeItem) {
					c.revision++
					c.state["account_ids"] = []any{"333333333333"}
				}
			}),
			Config:      account("444444444444"),
			ExpectError: regexp.MustCompile(`changed after the plan[\s\S]*setting\s+account_ids`),
		},
		resource.TestStep{
			Config: account("333333333333"),
			Check:  fake.expect("account_ids", credentialStateOf("account_ids"), []any{"333333333333"}),
		},
	)
}

func TestCredentialLostAnswers(t *testing.T) {
	fake := newCredentialFake(t)
	fake.loseCreates, fake.loseDeletes = 1, 1
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(`type = "aws.scan_role"`),
		Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttr(testCredential, "id", "cred_1"),
			fake.expectRequests("POST credentials", 2),
			func(*terraform.State) error {
				if len(fake.credentials) != 1 {
					return fmt.Errorf("the tenant has %d credentials, want 1", len(fake.credentials))
				}
				return nil
			},
		),
	})
}

// The create worked, although the last answer is a refusal. Without the advice, the next
// apply would make a second credential.
func TestCredentialUnexpectedRefusalOfACreate(t *testing.T) {
	fake := newCredentialFake(t)
	fake.busyCreates = 1
	credentialUnitTest(t, nil, resource.TestStep{
		Config:      credentialCode(`type = "aws.scan_role"`),
		ExpectError: regexp.MustCompile(`still\s+running[\s\S]*can\s+have\s+created\s+the\s+credential\s+anyway`),
	})
	fake.only()
}

// The generated client leaves the content out of an answer with another status.
func TestCredentialUnexpectedAnswer(t *testing.T) {
	fake := newCredentialFake(t)
	code := func(name string) string {
		return credentialCode(fmt.Sprintf("type = \"aws.scan_role\"\nname = %q", name))
	}
	refused := regexp.MustCompile(`without\s+the\s+expected\s+content`)
	odd := func(request string) func() { return fake.set(func() { fake.odd = request }) }
	credentialUnitTest(t, fake,
		resource.TestStep{PreConfig: odd("GET credentials/types"), Config: code("One"), ExpectError: refused},
		resource.TestStep{PreConfig: odd("POST credentials"), Config: code("One"), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content[\s\S]*can\s+have\s+created`)},
		resource.TestStep{
			// That create saved a credential, as the message warned.
			PreConfig: fake.set(func() { fake.odd = ""; clear(fake.credentials) }),
			Config:    code("One"),
		},
		resource.TestStep{PreConfig: odd("GET credentials/{id}"), Config: code("One"), ExpectError: refused},
		resource.TestStep{PreConfig: odd("PATCH credentials/{id}"), Config: code("Two"), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content[\s\S]*can\s+have\s+saved`)},
		resource.TestStep{PreConfig: odd(""), Config: code("Two")},
	)
}

func TestCredentialAnotherTenant(t *testing.T) {
	fake := newCredentialFake(t)
	first := fake.URL
	other := newCredentialFake(t)
	code := func(endpoint string) string {
		return fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", endpoint) + credentialCode(`type = "aws.scan_role"`)
	}
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code(first)},
		resource.TestStep{Config: code(other.URL), ExpectError: regexp.MustCompile("belongs to another tenant")},
		resource.TestStep{Config: code(first), ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop)},
	)
	if len(other.credentials) != 0 {
		t.Errorf("the other tenant has %d credentials, want none", len(other.credentials))
	}
}

// Without a refresh, the update and the delete have to check the tenant themselves.
func TestCredentialAnotherTenantWithoutRefresh(t *testing.T) {
	fake := newCredentialFake(t)
	first := fake.URL
	other := newCredentialFake(t)
	other.add("aws.scan_role", "Somebody else's", map[string]any{"account_ids": []any{}})
	code := func(endpoint, name string) string {
		return fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", endpoint) + credentialCode(fmt.Sprintf("type = \"aws.scan_role\"\nname = %q", name))
	}
	refused := regexp.MustCompile("belongs to another tenant")
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: credentialProviders,
		AdditionalCLIOptions: &resource.AdditionalCLIOptions{
			Plan: resource.PlanOptions{NoRefresh: true}, Apply: resource.ApplyOptions{AllowDeferral: false},
		},
		Steps: []resource.TestStep{
			{Config: code(first, "One")},
			{Config: code(other.URL, "Two"), ExpectError: refused},
			{Config: code(other.URL, "One"), Destroy: true, ExpectError: refused},
			{Config: code(first, "One")},
		},
	})
	if got := other.only().name; got != "Somebody else's" {
		t.Errorf("the credential of the other tenant is now called %q", got)
	}
}

func TestCredentialOldVersionOfSubimage(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`type = "aws.scan_role"`)
	fake.old = true
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code, PlanOnly: true, ExpectError: regexp.MustCompile("needs a newer version")},
		resource.TestStep{PreConfig: fake.set(func() { fake.old = false }), Config: code},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = true }),
			Config:    code, ExpectError: regexp.MustCompile("needs a newer version"),
		},
		// Every credential looks deleted, so without a check Terraform would forget one
		// that is no longer in the code, and not delete it.
		resource.TestStep{Config: `output "none" { value = 1 }`, ExpectError: regexp.MustCompile("needs a newer version")},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = false }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCredentialSecrets(t *testing.T) {
	fake := newCredentialFake(t)
	const arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example-AbCdEf"
	pat := func(arguments string) string { return credentialCode("type = \"github.pat\"\n" + arguments) }
	reference := func(c *credentialFakeItem) any { return c.reference["arn"] }
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: pat("secret_wo = \"first\"\nsecret_wo_version = 1"),
			Check:  fake.expect("secret", credentialSecretOf, any("first")),
			ConfigStateChecks: []statecheck.StateCheck{
				credentialAttribute("secret_wo", knownvalue.Null()), credentialAttribute("secret_ref", knownvalue.Null()),
			},
		},
		// Terraform can't see a new value without a new version.
		resource.TestStep{
			Config: pat("secret_wo = \"second\"\nsecret_wo_version = 1"), ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
			Check: fake.expect("secret", credentialSecretOf, any("first")),
		},
		// Another change doesn't send the secret again.
		resource.TestStep{
			Config: pat("secret_wo = \"second\"\nsecret_wo_version = 1\nsettings = { selected_orgs = [\"example\"] }"),
			Check:  fake.expect("secret", credentialSecretOf, any("first")),
		},
		resource.TestStep{
			Config: pat("secret_wo = \"second\"\nsecret_wo_version = 2\nsettings = { selected_orgs = [\"example\"] }"),
			Check:  fake.expect("secret", credentialSecretOf, any("second")),
		},
		resource.TestStep{
			Config: pat(fmt.Sprintf("secret_ref = { arn = %q }", arn)),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("secret", credentialSecretOf, nil), fake.expect("secret_ref", reference, any(arn)),
			),
		},
		resource.TestStep{
			ResourceName: testCredential, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"change_id"},
		},
		// Somebody moves the secret into Subimage. The API then describes it in a form
		// that it doesn't take back.
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.reference, c.secret = nil, "outside" }),
			Config:    pat(fmt.Sprintf("secret_ref = { arn = %q }", arn)), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: fake.expect("secret_ref", reference, any(arn)),
		},
		resource.TestStep{Config: pat(""), ExpectError: regexp.MustCompile("Missing secret")},
		resource.TestStep{
			Config: pat("secret_wo = \"third\""),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("secret", credentialSecretOf, any("third")), fake.expect("secret_ref", reference, nil),
			),
		},
	)
}

// Terraform sends what the plan shows, and not what the code has.
func TestCredentialSecretReferenceWithIgnoreChanges(t *testing.T) {
	fake := newCredentialFake(t)
	arn := func(name string) string {
		return "arn:aws:secretsmanager:us-east-1:123456789012:secret:" + name
	}
	code := func(secret, ignored string) string {
		return credentialCode("type = \"github.pat\"\n" + secret + "\nlifecycle {\n  ignore_changes = [" + ignored + "]\n}")
	}
	reference := func(name, via string) string {
		return fmt.Sprintf("secret_ref = { arn = %q, via_credential_id = %q }", arn(name), via)
	}
	sent := func(name, via string) resource.TestCheckFunc {
		return fake.expect("secret_ref", func(c *credentialFakeItem) any { return c.reference },
			map[string]any{"store": "aws_secrets_manager", "arn": arn(name), "via_credential_id": via})
	}
	const written = "secret_wo = \"example\"\nsecret_wo_version = 1"
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code(reference("one", "cred_8"), ""), Check: sent("one", "cred_8")},
		resource.TestStep{
			Config: code(reference("two", "cred_9"), "secret_ref.via_credential_id"), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: sent("two", "cred_8"),
		},
		// Terraform keeps the reference, so it can't also send the new secret.
		resource.TestStep{Config: code(written, "secret_ref"), PlanOnly: true, ExpectError: regexp.MustCompile(`More than one secret[\s\S]*Remove\s+secret_ref\s+from\s+ignore_changes`)},
		resource.TestStep{Config: code(written, ""), Check: fake.expect("secret", credentialSecretOf, any("example"))},
		// Somebody moves the secret out of Subimage. The code ignores that, and an update
		// that sends no secret still works.
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) {
				c.secret, c.reference = nil, map[string]any{"store": "aws_secrets_manager", "arn": arn("three"), "via_credential_id": "cred_8"}
			}),
			Config: code(written+"\nname = \"Renamed\"", "secret_ref"), Check: sent("three", "cred_8"),
		},
	)
}

// An argument that Terraform doesn't know during the plan can still turn out to be null.
func TestCredentialSecretKnownOnlyDuringTheApply(t *testing.T) {
	for name, test := range map[string]struct{ code, want string }{
		"a type without a secret": {"type = \"aws.scan_role\"\nsecret_wo = local.no ? \"example\" : null", ""},
		"the other form":          {"type = \"github.pat\"\nsecret_wo = \"example\"\nsecret_fields_wo = local.no ? { token = \"example\" } : null", ""},
		"a version": {`type = "github.pat"
			secret_ref        = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example" }
			secret_wo_version = local.no ? 1 : null`, ""},
		"a mistake": {"type = \"aws.scan_role\"\nsecret_wo = local.no ? null : \"example\"", "has no secret"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			step := resource.TestStep{Config: "resource \"terraform_data\" \"no\" {\n  input = false\n}\nlocals {\n  no = terraform_data.no.output\n}\n" + credentialCode(test.code)}
			if test.want != "" {
				step.ExpectError = regexp.MustCompile(test.want)
			}
			credentialUnitTest(t, fake, step)
			if len(fake.credentials) > 0 || test.want != "" && len(fake.bodies) > 0 {
				t.Errorf("the provider sent %d changes, and %d credentials are left", len(fake.bodies), len(fake.credentials))
			}
		})
	}
}

func TestCredentialSecretWithSeveralFields(t *testing.T) {
	fake := newCredentialFake(t)
	key := func(fields string, version int) string {
		return credentialCode(fmt.Sprintf("type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\" }\nsecret_fields_wo = { %s }\nsecret_wo_version = %d", fields, version))
	}
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: key(`private_key = "first", passphrase = "example"`, 1),
			Check:  fake.expect("secret", credentialSecretOf, any(map[string]any{"private_key": "first", "passphrase": "example"})),
		},
		resource.TestStep{
			Config: key(`private_key = "second", passphrase = null`, 2),
			Check:  fake.expect("secret", credentialSecretOf, any(map[string]any{"private_key": "second"})),
		},
	)
}

func TestCredentialMistakesAreFoundInThePlan(t *testing.T) {
	fake := newCredentialFake(t)
	const secret = "misplaced-secret-value"
	for _, test := range []struct{ code, want string }{
		{`type = "aws.nothing"`, `aws\.bucket_role,\s+aws\.scan_role,\s+aws\.secrets_role`},
		{`type = "github.app"`, "has to approve github.app"},
		{`type = "gcp.gke_workload"`, "isn't available"},
		{`type = "aws.secrets_role"`, "needs a value for account_id"},
		{"type = \"aws.scan_role\"\nname = \" Example\"", "Invalid name"},
		{"type = \"aws.scan_role\"\nsettings = [var.secret]", "must be an object"},
		{"type = \"aws.scan_role\"\nsettings = { acount_ids = [var.secret] }", `no setting named acount_ids[\s\S]*account_ids`},
		{"type = \"aws.scan_role\"\nsettings = { verification_note = var.secret }", "Subimage sets verification_note itself"},
		{"type = \"aws.scan_role\"\nsecret_wo = var.secret", "has no secret"},
		{`type = "github.pat"`, "Missing secret"},
		{"type = \"github.pat\"\nsettings = { token = var.secret }", "token is a secret"},
		{"type = \"github.pat\"\nsecret_wo = \"\"", "secret is empty"},
		{"type = \"github.pat\"\nsecret_fields_wo = { token = var.secret }", "wrong form"},
		{"type = \"github.pat\"\nsecret_ref = { arn = var.secret }", "Not the ARN of a secret"},
		{"type = \"github.pat\"\nsecret_wo = var.secret\nsecret_ref = { arn = \"arn:aws:secretsmanager:us-east-1:123456789012:secret:example\" }", "More than one secret"},
		{"type = \"github.pat\"\nsecret_wo_version = 1\nsecret_ref = { arn = \"arn:aws:secretsmanager:us-east-1:123456789012:secret:example\" }", "No write-only secret"},
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\" }\nsecret_wo = var.secret", "private_key, passphrase"},
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\" }\nsecret_fields_wo = { passphrase = var.secret }", "needs a value for private_key"},
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\" }\nsecret_fields_wo = { private_key = \"x\", (var.secret) = \"x\" }", "field that doesn't exist"},
	} {
		t.Run(test.want, func(t *testing.T) {
			// Terraform breaks a long message into lines.
			want, checked := regexp.MustCompile(strings.ReplaceAll(test.want, " ", `\s+`)), false
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: credentialProviders,
				// A message quotes the code, so the value comes from a variable.
				Steps: []resource.TestStep{{
					Config:          "variable \"secret\" {}\n" + credentialCode(test.code),
					ConfigVariables: config.Variables{"secret": config.StringVariable(secret)},
					PlanOnly:        true,
				}},
				ErrorCheck: func(err error) error {
					checked = true
					if !want.MatchString(err.Error()) {
						return err
					}
					if strings.Contains(err.Error(), secret) {
						t.Errorf("the message shows the value: %s", err)
					}
					return nil
				},
			})
			if !checked {
				t.Error("the plan has no error")
			}
		})
	}
	if len(fake.bodies) > 0 {
		t.Errorf("the provider sent %d changes, want none", len(fake.bodies))
	}
}

func TestCredentialValuesKnownOnlyDuringTheApply(t *testing.T) {
	fake := newCredentialFake(t)
	code := func(account string) string {
		return fmt.Sprintf("resource \"terraform_data\" \"account\" {\n  input = %q\n}\n", account) +
			credentialCode(`
				type     = "aws.secrets_role"
				settings = { account_id = terraform_data.account.output }`)
	}
	externalID := tfjsonpath.New("computed").AtMapKey("external_id")
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: code("123456789012"),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue(testCredential, externalID, knownvalue.StringExact("random-external-id-1")),
			},
		},
		// An edit keeps the external ID, so the plan doesn't show a change to the role
		// that uses it.
		resource.TestStep{
			Config: code("210987654321"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(testCredential, externalID, knownvalue.StringExact("random-external-id-1")),
				plancheck.ExpectUnknownValue(testCredential, tfjsonpath.New("change_id")),
			}},
			Check: fake.expect("account_id", credentialStateOf("account_id"), any("210987654321")),
		},
	)
}

func TestCredentialOnePerTenant(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.secrets_role", nil, map[string]any{"account_id": "123456789012"})
	credentialUnitTest(t, nil, resource.TestStep{
		Config:      credentialCode("type = \"aws.secrets_role\"\nsettings = { account_id = \"123456789012\" }"),
		ExpectError: regexp.MustCompile(`one per tenant[\s\S]*import it`),
	})
}

func TestCredentialThatDoesNotWorkYetIsSaved(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals = 1
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(`type = "aws.scan_role"`),
		ConfigStateChecks: []statecheck.StateCheck{
			credentialAttribute("status", knownvalue.StringExact("needs_reinstall")),
		},
	})
}

// A provider's error can quote the secret that it refused.
func TestCredentialRefusalStaysOutOfTheState(t *testing.T) {
	const secret = "example-token-Zq7RkP2v"
	fake := newCredentialFake(t)
	fake.refusals, fake.refusal = 1, "Invalid token: "+secret
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode("type = \"aws.scan_role\"") + "data \"subimage_credential\" \"test\" {\n  id = subimage_credential.test.id\n}\n",
		Check: func(state *terraform.State) error {
			items := state.RootModule().Resources
			if len(items) != 2 {
				return fmt.Errorf("the state has %d items, want 2", len(items))
			}
			for name, item := range items {
				if status := item.Primary.Attributes["status"]; status != "needs_reinstall" {
					return fmt.Errorf("the status of %s is %q", name, status)
				}
				if text := fmt.Sprint(item.Primary.Attributes); strings.Contains(text, secret) {
					return fmt.Errorf("%s holds the secret: %s", name, text)
				}
			}
			return nil
		},
	})
}

func TestCredentialWaitsForABackgroundVerification(t *testing.T) {
	fake := newCredentialFake(t)
	fake.pollsLeft = 3
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config:            credentialCode(`type = "aws.scan_role"`),
			ConfigStateChecks: []statecheck.StateCheck{credentialAttribute("status", knownvalue.StringExact("active"))},
		},
		resource.TestStep{
			Config:            credentialCode("type = \"aws.scan_role\"\nsettings = { account_ids = [\"123456789012\"] }"),
			ConfigStateChecks: []statecheck.StateCheck{credentialAttribute("status", knownvalue.StringExact("active"))},
		},
	)
}

func TestCredentialInUseIsNotDeleted(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`type = "aws.scan_role"`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.bound["cred_1"] = "cfg_example" }),
			Config:    code, Destroy: true,
			ExpectError: regexp.MustCompile(`still\s+uses\s+the\s+credential[\s\S]*cfg_example[\s\S]*credential_ids`),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { clear(fake.bound) }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
		},
	)
}

// This test runs only with TF_ACC=1, against the tenant in the SUBIMAGE_ variables.
// It makes a credential for an account that doesn't exist, so the credential never
// works, and deletes it again.
func TestAccCredential(t *testing.T) {
	name := "tf-acc-" + acctest.RandString(8)
	code := func(name string) string {
		return credentialCode(fmt.Sprintf("type = \"aws.scan_role\"\nname = %q\nsettings = { account_ids = [\" 123456789012\"] }", name))
	}
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			for _, variable := range []string{"SUBIMAGE_ENDPOINT", "SUBIMAGE_CLIENT_ID", "SUBIMAGE_CLIENT_SECRET"} {
				if os.Getenv(variable) == "" {
					t.Fatalf("set %s to run this test", variable)
				}
			}
		},
		ProtoV6ProviderFactories: credentialProviders,
		Steps: []resource.TestStep{
			{Config: code(name)},
			{Config: code(name + "-renamed"), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate)},
			{ResourceName: testCredential, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"change_id", "settings", "status", "computed"}},
			{
				Config: code(name+"-renamed") + "data \"subimage_credential\" \"test\" {\n  id = subimage_credential.test.id\n}\ndata \"subimage_credential_setup\" \"test\" {\n  type = \"aws.scan_role\"\n}\n",
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrPair("data.subimage_credential.test", "id", testCredential, "id"),
					resource.TestCheckResourceAttrSet("data.subimage_credential_setup.test", "values.%"),
				),
			},
		},
	})
}
