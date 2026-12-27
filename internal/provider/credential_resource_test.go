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

const (
	testCredential = "subimage_credential.test"

	// credentialRole is for a test where any credential will do.
	credentialRole = `
		type     = "aws.scan_role"
		settings = { account_ids = ["123456789012"] }
`
)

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

func credentialNameOf(credential *credentialFakeItem) any { return credential.name }

func credentialRevisionOf(credential *credentialFakeItem) any { return credential.revision }

func credentialReferenceIn(credential *credentialFakeItem) any { return credential.reference }

// expectCount checks how many credentials the tenant has.
func (f *credentialFake) expectCount(want int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := len(f.credentials); got != want {
			return fmt.Errorf("the tenant has %d credentials, want %d", got, want)
		}
		return nil
	}
}

// credentialStateWithout checks that no value in the state has the text.
func credentialStateWithout(text string) resource.TestCheckFunc {
	return func(state *terraform.State) error {
		for name, item := range state.RootModule().Resources {
			if attributes := fmt.Sprint(item.Primary.Attributes); strings.Contains(attributes, text) {
				return fmt.Errorf("%s has %q: %s", name, text, attributes)
			}
		}
		return nil
	}
}

func TestCredentialCreateSavesTheCredential(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(`
			type     = "aws.scan_role"
			name     = "Example"
			settings = { account_ids = ["123456789012"] }`),
		Check: resource.ComposeTestCheckFunc(
			fake.expect("the name", credentialNameOf, any("Example")),
			fake.expect("account_ids", credentialStateOf("account_ids"), []any{"123456789012"}),
		),
		ConfigStateChecks: []statecheck.StateCheck{
			credentialAttribute("id", knownvalue.StringExact("cred_1")),
			credentialAttribute("tenant", knownvalue.StringExact(fake.URL)),
			credentialAttribute("status", knownvalue.StringExact("active")),
		},
	})
}

// Subimage removes the spaces and the second copy.
func TestCredentialSettingThatSubimageRewritesIsNoChange(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`
		type     = "aws.scan_role"
		settings = { account_ids = [" 123456789012", "123456789012"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code, Check: fake.expect("account_ids", credentialStateOf("account_ids"), []any{"123456789012"})},
		resource.TestStep{Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop)},
	)
}

// A verification depends on the change ID, and a new name is no reason to verify again.
func TestCredentialNewNameKeepsTheChangeID(t *testing.T) {
	fake := newCredentialFake(t)
	same := statecheck.CompareValue(compare.ValuesSame())
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "One"
				settings = { account_ids = ["123456789012"] }`),
			ConfigStateChecks: []statecheck.StateCheck{same.AddStateValue(testCredential, tfjsonpath.New("change_id"))},
		},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "Two"
				settings = { account_ids = ["123456789012"] }`),
			ConfigPlanChecks:  credentialAction(plancheck.ResourceActionUpdate),
			ConfigStateChecks: []statecheck.StateCheck{same.AddStateValue(testCredential, tfjsonpath.New("change_id"))},
			Check:             fake.expect("the name", credentialNameOf, any("Two")),
		},
	)
}

func TestCredentialNewSettingsChangeTheChangeID(t *testing.T) {
	fake := newCredentialFake(t)
	differ := statecheck.CompareValue(compare.ValuesDiffer())
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["111111111111"] }`),
			ConfigStateChecks: []statecheck.StateCheck{differ.AddStateValue(testCredential, tfjsonpath.New("change_id"))},
		},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["222222222222"] }`),
			ConfigPlanChecks:  credentialAction(plancheck.ResourceActionUpdate),
			ConfigStateChecks: []statecheck.StateCheck{differ.AddStateValue(testCredential, tfjsonpath.New("change_id"))},
			Check:             fake.expect("account_ids", credentialStateOf("account_ids"), []any{"222222222222"}),
		},
	)
}

func TestCredentialArgumentsThatLeaveTheCodeAreReset(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			name     = "Example"
			settings = { account_ids = ["123456789012"], management_account_ids = ["123456789012"] }`)},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["123456789012"] }`),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("the name", credentialNameOf, nil),
				fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{}),
			),
		},
	)
}

func TestCredentialNewTypeReplacesTheCredential(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialRole)},
		resource.TestStep{
			Config: credentialCode(`
				type      = "github.pat"
				secret_wo = "example"`),
			ConfigPlanChecks: credentialAction(plancheck.ResourceActionDestroyBeforeCreate),
			Check: resource.ComposeTestCheckFunc(
				fake.expectCount(1),
				fake.expect("the type", func(c *credentialFakeItem) any { return c.typeID }, any("github.pat")),
			),
		},
	)
}

func TestCredentialImportReadsEveryArgument(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			name     = "Example"
			settings = { account_ids = ["123456789012"] }`)},
		resource.TestStep{
			ResourceName: testCredential, ImportState: true, ImportStateVerify: true,
			// Each import makes a new change ID.
			ImportStateVerifyIgnore: []string{"change_id"},
		},
	)
}

// The code has the default of api_url, which an import can't know.
func TestCredentialImportThenPlanIsEmpty(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("github.pat", "Example", map[string]any{"selected_orgs": []any{"example"}, "login": "example-user"}).secret = "existing"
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
				credentialAttribute("computed", knownvalue.ObjectPartial(map[string]knownvalue.Check{"login": knownvalue.StringExact("example-user")})),
			},
		},
	)
}

// An import doesn't know which defaults the code has. The first update records them, so
// that Terraform resets them when they leave the code.
func TestCredentialFirstUpdateAfterAnImportManagesTheDefaultsInTheCode(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "One", map[string]any{"account_ids": []any{"123456789012"}})
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "One"
				settings = { account_ids = ["123456789012"], management_account_ids = [] }`),
			ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true,
		},
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			name     = "Two"
			settings = { account_ids = ["123456789012"], management_account_ids = [] }`)},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = []any{"111111111111"} }),
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "Two"
				settings = { account_ids = ["123456789012"] }`),
			Check: fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{}),
		},
	)
}

func TestCredentialNewDefaultInTheCodeIsAChangeOnceTheImportIsOver(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "One", map[string]any{"account_ids": []any{"123456789012"}})
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "One"
				settings = { account_ids = ["123456789012"] }`),
			ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true,
		},
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			name     = "Two"
			settings = { account_ids = ["123456789012"] }`)},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				name     = "Two"
				settings = { account_ids = ["123456789012"], management_account_ids = [] }`),
			ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
		},
	)
}

func TestCredentialSettingThatIsNotInTheCodeIsLeftAlone(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`
		type     = "aws.scan_role"
		settings = { account_ids = ["123456789012"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = []any{"210987654321"} }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCredentialChangesOutsideTerraformAreUndone(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(`
		type     = "aws.scan_role"
		name     = "Example"
		settings = { account_ids = ["123456789012"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) {
				c.name = "Changed"
				c.state["account_ids"] = []any{"210987654321"}
			}),
			Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("the name", credentialNameOf, any("Example")),
				fake.expect("account_ids", credentialStateOf("account_ids"), []any{"123456789012"}),
			),
		},
	)
}

func TestCredentialDeletedOutsideTerraformIsCreatedAgain(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(credentialRole)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.set(func() { clear(fake.credentials) }),
			Config:    code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionCreate),
			Check: fake.expectCount(1),
		},
	)
}

// credentialEdit is a change that somebody makes in Subimage while Terraform applies.
func credentialEdit(setting string) func(*credentialFakeItem) {
	return func(c *credentialFakeItem) {
		c.revision++
		c.state[setting] = []any{"999999999999"}
	}
}

// Somebody changes a setting that this update doesn't send, or that it already sent.
func TestCredentialChangeDuringAnUpdateShowsInTheNextPlan(t *testing.T) {
	for name, test := range map[string]struct {
		during  func(*credentialFake)
		code    string
		setting string
		want    []any
	}{
		"while the name changes": {
			func(f *credentialFake) { f.beforePatch = credentialEdit("account_ids") },
			`type = "aws.scan_role"
			 name = "Two"
			 settings = { account_ids = ["111111111111"], management_account_ids = [] }`,
			"account_ids", []any{"111111111111"},
		},
		"while another setting changes": {
			func(f *credentialFake) { f.beforePatch = credentialEdit("management_account_ids") },
			`type = "aws.scan_role"
			 name = "One"
			 settings = { account_ids = ["222222222222"], management_account_ids = [] }`,
			"management_account_ids", []any{},
		},
		"during the verification": {
			func(f *credentialFake) { f.whileVerifying = credentialEdit("account_ids") },
			`type = "aws.scan_role"
			 name = "One"
			 settings = { account_ids = ["222222222222"], management_account_ids = [] }`,
			"account_ids", []any{"222222222222"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(`
					type     = "aws.scan_role"
					name     = "One"
					settings = { account_ids = ["111111111111"], management_account_ids = [] }`)},
				resource.TestStep{PreConfig: fake.set(func() { test.during(fake) }), Config: credentialCode(test.code), ExpectNonEmptyPlan: true},
				resource.TestStep{
					Config: credentialCode(test.code), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
					Check: fake.expect(test.setting, credentialStateOf(test.setting), test.want),
				},
			)
		})
	}
}

func TestCredentialChangeDuringACreateShowsInTheNextPlan(t *testing.T) {
	fake := newCredentialFake(t)
	fake.whileVerifying = credentialEdit("account_ids")
	code := credentialCode(`
		type     = "aws.scan_role"
		settings = { account_ids = ["111111111111"] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code, ExpectNonEmptyPlan: true},
		resource.TestStep{
			Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: fake.expect("account_ids", credentialStateOf("account_ids"), []any{"111111111111"}),
		},
	)
}

// The import didn't record the default in the code, and this update does.
func TestCredentialChangeDuringTheFirstUpdateAfterAnImportShowsInTheNextPlan(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "One", map[string]any{"account_ids": []any{"111111111111"}})
	code := credentialCode(`
		type     = "aws.scan_role"
		name     = "Two"
		settings = { account_ids = ["111111111111"], management_account_ids = [] }`)
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: code, ResourceName: testCredential, ImportState: true, ImportStateId: "cred_1", ImportStatePersist: true,
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.beforePatch = credentialEdit("management_account_ids") }),
			Config:    code, ExpectNonEmptyPlan: true,
		},
		resource.TestStep{
			Config: code, ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{}),
		},
	)
}

// The code gets a setting that already has its value in Subimage. Terraform changes
// nothing there, and resets the setting when it leaves the code.
func TestCredentialSettingThatAlreadyHasItsValueIsManagedFromThenOn(t *testing.T) {
	for name, test := range map[string]struct {
		saved []any
		code  string
	}{
		"a value from Subimage": {[]any{"210987654321"}, `{ account_ids = ["123456789012"], management_account_ids = ["210987654321"] }`},
		"the default":           {[]any{}, `{ account_ids = ["123456789012"], management_account_ids = [] }`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(credentialRole), Check: fake.expect("the revision", credentialRevisionOf, 2)},
				resource.TestStep{
					// This is revision 3, and an update by Terraform would make a fourth.
					PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = test.saved }),
					Config:    credentialCode("type = \"aws.scan_role\"\nsettings = " + test.code), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
					Check: fake.expect("the revision", credentialRevisionOf, 3),
				},
				resource.TestStep{
					PreConfig: fake.change(func(c *credentialFakeItem) { c.state["management_account_ids"] = []any{"111111111111"} }),
					Config:    credentialCode(credentialRole),
					Check:     fake.expect("management_account_ids", credentialStateOf("management_account_ids"), []any{}),
				},
			)
		})
	}
}

// A verification raises the revision, and changes nothing that the user wrote.
func TestCredentialVerificationDuringAnUpdateIsNoConflict(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			settings = { account_ids = ["111111111111"] }`)},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.beforePatch = func(c *credentialFakeItem) { c.revision++ } }),
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["222222222222"] }`),
			Check: fake.expect("account_ids", credentialStateOf("account_ids"), []any{"222222222222"}),
		},
	)
}

func TestCredentialUpdateNeverOverwritesSomebodysChange(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(`
			type     = "aws.scan_role"
			settings = { account_ids = ["111111111111"] }`)},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.beforePatch = credentialEdit("account_ids") }),
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["222222222222"] }`),
			ExpectError: regexp.MustCompile(`changed after the plan[\s\S]*setting\s+account_ids`),
		},
		// This plan is empty only if the tenant still has that change.
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["999999999999"] }`),
			ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCredentialCreateWithALostAnswerMakesOneCredential(t *testing.T) {
	fake := newCredentialFake(t)
	fake.loseCreates = 1
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(credentialRole),
		Check:  resource.ComposeTestCheckFunc(fake.expectCount(1), resource.TestCheckResourceAttr(testCredential, "id", "cred_1")),
	})
}

// The second try finds no credential, because the first one deleted it.
func TestCredentialDeleteWithALostAnswerSucceeds(t *testing.T) {
	fake := newCredentialFake(t)
	fake.loseDeletes = 1
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialRole)},
		resource.TestStep{Config: credentialCode(credentialRole), Destroy: true, Check: fake.expectCount(0)},
	)
}

// The create worked, although the last answer is a refusal. Without the advice, the next
// apply would make a second credential.
func TestCredentialRefusedCreateThatCanHaveWorkedSaysSo(t *testing.T) {
	fake := newCredentialFake(t)
	fake.busyCreates = 1
	credentialUnitTest(t, nil, resource.TestStep{
		Config:      credentialCode(credentialRole),
		ExpectError: regexp.MustCompile(`still\s+running[\s\S]*can\s+have\s+created\s+the\s+credential\s+anyway`),
	})
	fake.only()
}

// The generated client leaves the content out of an answer with a status that the API
// doesn't document.
func TestCredentialCreateWithAnUnexpectedAnswerSaysThatItCanHaveWorked(t *testing.T) {
	fake := newCredentialFake(t)
	fake.odd = "POST credentials"
	credentialUnitTest(t, nil, resource.TestStep{
		Config:      credentialCode(credentialRole),
		ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content[\s\S]*can\s+have\s+created`),
	})
	fake.only()
}

func TestCredentialUnexpectedAnswerIsAnError(t *testing.T) {
	for request, want := range map[string]string{
		"GET credentials/types":  `without\s+the\s+expected\s+content`,
		"GET credentials/{id}":   `without\s+the\s+expected\s+content`,
		"PATCH credentials/{id}": `without\s+the\s+expected\s+content[\s\S]*can\s+have\s+saved`,
	} {
		t.Run(request, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(credentialRole)},
				resource.TestStep{
					PreConfig: fake.set(func() { fake.odd = request }),
					Config:    credentialCode(credentialRole + `name = "Example"`), ExpectError: regexp.MustCompile(want),
				},
				// Without this, the test couldn't delete the credential.
				resource.TestStep{PreConfig: fake.set(func() { fake.odd = "" }), Config: credentialCode(credentialRole)},
			)
		})
	}
}

func TestCredentialStateOfAnotherTenantIsRefused(t *testing.T) {
	fake := newCredentialFake(t)
	first := fake.URL
	other := newCredentialFake(t)
	code := func(endpoint string) string {
		return fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", endpoint) + credentialCode(credentialRole)
	}
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code(first)},
		resource.TestStep{Config: code(other.URL), ExpectError: regexp.MustCompile("belongs to another tenant")},
		resource.TestStep{Config: code(first), ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop), Check: other.expectCount(0)},
	)
}

// Without a refresh, the update and the delete have to check the tenant themselves. The
// other tenant has a credential with the same ID.
func TestCredentialOfAnotherTenantIsNotChangedWithoutARefresh(t *testing.T) {
	for name, step := range map[string]resource.TestStep{
		"an update": {Config: credentialCode(credentialRole + `name = "Two"`)},
		"a delete":  {Config: credentialCode(credentialRole + `name = "One"`), Destroy: true},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			first := fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", fake.URL)
			other := newCredentialFake(t)
			other.add("aws.scan_role", "Somebody else's", map[string]any{"account_ids": []any{"123456789012"}})
			step.ExpectError = regexp.MustCompile("belongs to another tenant")
			shortenCredentialWaits(t)
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: credentialProviders,
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps: []resource.TestStep{
					{Config: first + credentialCode(credentialRole+`name = "One"`)},
					// The SUBIMAGE_ variables have the address of the other tenant.
					step,
					{
						Config: first + credentialCode(credentialRole+`name = "One"`),
						Check:  other.expect("the name", credentialNameOf, any("Somebody else's")),
					},
				},
			})
		})
	}
}

func TestCredentialPlanNeedsAVersionOfSubimageWithCredentials(t *testing.T) {
	fake := newCredentialFake(t)
	fake.old = true
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(credentialRole), PlanOnly: true, ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/credentials`),
	})
}

// To a version of Subimage without credentials, every credential looks deleted.
func TestCredentialIsNotForgottenWhenSubimageIsAnOldVersion(t *testing.T) {
	for name, code := range map[string]string{
		"in the code":     credentialCode(credentialRole),
		"not in the code": `output "none" { value = 1 }`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(credentialRole)},
				resource.TestStep{
					PreConfig: fake.set(func() { fake.old = true }),
					Config:    code, ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/credentials`),
				},
				resource.TestStep{
					PreConfig: fake.set(func() { fake.old = false }),
					Config:    credentialCode(credentialRole), ConfigPlanChecks: credentialAction(plancheck.ResourceActionNoop),
				},
			)
		})
	}
}

func TestCredentialSecretIsSentAndNotStored(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(`
			type      = "github.pat"
			secret_wo = "example-token"`),
		Check: resource.ComposeTestCheckFunc(
			fake.expect("the secret", credentialSecretOf, any("example-token")),
			credentialStateWithout("example-token"),
		),
	})
}

func TestCredentialSecretFieldsAreSentWithoutNulls(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialCode(`
				type              = "snowflake.key_pair"
				settings          = { account = "EXAMPLE", user = "EXAMPLE" }
				secret_fields_wo  = { private_key = "first", passphrase = "example" }
				secret_wo_version = 1`),
			Check: fake.expect("the secret", credentialSecretOf, any(map[string]any{"private_key": "first", "passphrase": "example"})),
		},
		resource.TestStep{
			Config: credentialCode(`
				type              = "snowflake.key_pair"
				settings          = { account = "EXAMPLE", user = "EXAMPLE" }
				secret_fields_wo  = { private_key = "second", passphrase = null }
				secret_wo_version = 2`),
			Check: fake.expect("the secret", credentialSecretOf, any(map[string]any{"private_key": "second"})),
		},
	)
}

func TestCredentialSecretIsSentAgainOnlyWithANewVersion(t *testing.T) {
	for name, test := range map[string]struct {
		code   string
		action plancheck.ResourceActionType
		want   string
	}{
		"the same version": {`secret_wo = "second"
			secret_wo_version = 1`, plancheck.ResourceActionNoop, "first"},
		"the same version, and another change": {`secret_wo = "second"
			secret_wo_version = 1
			settings = { selected_orgs = ["example"] }`, plancheck.ResourceActionUpdate, "first"},
		"a new version": {`secret_wo = "second"
			secret_wo_version = 2`, plancheck.ResourceActionUpdate, "second"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(`
					type              = "github.pat"
					secret_wo         = "first"
					secret_wo_version = 1`)},
				resource.TestStep{
					Config:           credentialCode("type = \"github.pat\"\n" + test.code),
					ConfigPlanChecks: credentialAction(test.action),
					Check:            fake.expect("the secret", credentialSecretOf, any(test.want)),
				},
			)
		})
	}
}

const (
	credentialWithSecret = `
		type      = "github.pat"
		secret_wo = "example"
`
	credentialWithReference = `
		type       = "github.pat"
		secret_ref = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:one", via_credential_id = "cred_8" }
`
)

// credentialFakeReference is how the API describes a secret in AWS Secrets Manager.
func credentialFakeReference(arn, via string) map[string]any {
	return map[string]any{"store": "aws_secrets_manager", "arn": arn, "via_credential_id": via}
}

func TestCredentialSecretReferenceReplacesAStoredSecret(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithSecret)},
		resource.TestStep{
			Config: credentialCode(credentialWithReference),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("the secret", credentialSecretOf, nil),
				fake.expect("secret_ref", credentialReferenceIn, credentialFakeReference("arn:aws:secretsmanager:us-east-1:123456789012:secret:one", "cred_8")),
			),
		},
	)
}

func TestCredentialStoredSecretReplacesASecretReference(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{
			Config: credentialCode(credentialWithSecret),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("the secret", credentialSecretOf, any("example")),
				fake.expect("secret_ref", credentialReferenceIn, map[string]any(nil)),
			),
		},
	)
}

func TestCredentialImportReadsTheSecretReference(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{
			ResourceName: testCredential, ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"change_id"},
		},
	)
}

// The API then describes the secret in a form that it doesn't take back.
func TestCredentialSecretThatSomebodyMovedIntoSubimageIsMovedBack(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.reference, c.secret = nil, "outside" }),
			Config:    credentialCode(credentialWithReference), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: fake.expect("secret_ref", credentialReferenceIn, credentialFakeReference("arn:aws:secretsmanager:us-east-1:123456789012:secret:one", "cred_8")),
		},
	)
}

func TestCredentialSecretReferenceNeedsAReplacement(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{Config: credentialCode(`type = "github.pat"`), ExpectError: regexp.MustCompile("Missing secret")},
	)
}

// With ignore_changes, the plan has another reference than the code.
func TestCredentialSendsTheSecretReferenceOfThePlan(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{
			Config: credentialCode(`
				type       = "github.pat"
				secret_ref = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:two", via_credential_id = "cred_9" }
				lifecycle {
				  ignore_changes = [secret_ref.via_credential_id]
				}`),
			ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check:            fake.expect("secret_ref", credentialReferenceIn, credentialFakeReference("arn:aws:secretsmanager:us-east-1:123456789012:secret:two", "cred_8")),
		},
	)
}

// Terraform keeps the reference, so it can't also send the new secret.
func TestCredentialNewSecretBesideAnIgnoredReferenceIsRefused(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithReference)},
		resource.TestStep{
			Config: credentialCode(`
				type              = "github.pat"
				secret_wo         = "example"
				secret_wo_version = 1
				lifecycle {
				  ignore_changes = [secret_ref]
				}`),
			PlanOnly: true, ExpectError: regexp.MustCompile(`More than one secret[\s\S]*Remove\s+secret_ref\s+from\s+ignore_changes`),
		},
	)
}

// Somebody moves the secret out of Subimage, and the code ignores that.
func TestCredentialUpdateKeepsAnIgnoredSecretReference(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialWithSecret)},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) {
				c.secret, c.reference = nil, credentialFakeReference("arn:aws:secretsmanager:us-east-1:123456789012:secret:outside", "cred_8")
			}),
			Config: credentialCode(credentialWithSecret + `
				name = "Renamed"
				lifecycle {
				  ignore_changes = [secret_ref]
				}`),
			Check: resource.ComposeTestCheckFunc(
				fake.expect("the name", credentialNameOf, any("Renamed")),
				fake.expect("secret_ref", credentialReferenceIn, credentialFakeReference("arn:aws:secretsmanager:us-east-1:123456789012:secret:outside", "cred_8")),
			),
		},
	)
}

// credentialUnknownNo is a condition that's false, which Terraform learns only during the
// apply.
const credentialUnknownNo = `
resource "terraform_data" "no" {
  input = false
}
locals {
  no = terraform_data.no.output
}
`

func TestCredentialArgumentThatTurnsOutToBeNullIsAccepted(t *testing.T) {
	for name, code := range map[string]string{
		"a secret for a type without one": credentialRole + `secret_wo = local.no ? "example" : null`,
		"the other form of the secret":    credentialWithSecret + `secret_fields_wo = local.no ? { token = "example" } : null`,
		"a version beside a reference":    credentialWithReference + `secret_wo_version = local.no ? 1 : null`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake, resource.TestStep{Config: credentialUnknownNo + credentialCode(code), Check: fake.expectCount(1)})
		})
	}
}

func TestCredentialMistakeKnownOnlyDuringTheApplyCreatesNothing(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake, resource.TestStep{
		Config:      credentialUnknownNo + credentialCode(credentialRole+`secret_wo = local.no ? null : "example"`),
		ExpectError: regexp.MustCompile("has no secret"),
	})
	if len(fake.bodies) > 0 {
		t.Errorf("the provider sent %d changes, want none", len(fake.bodies))
	}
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
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\", user = \"EXAMPLE\" }\nsecret_wo = var.secret", "private_key, passphrase"},
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\", user = \"EXAMPLE\" }\nsecret_fields_wo = { passphrase = var.secret }", "needs a value for private_key"},
		{"type = \"snowflake.key_pair\"\nsettings = { account = \"EXAMPLE\", user = \"EXAMPLE\" }\nsecret_fields_wo = { private_key = \"x\", (var.secret) = \"x\" }", "field that doesn't exist"},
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

func TestCredentialSettingKnownOnlyDuringTheApplyIsSent(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake, resource.TestStep{
		Config: "resource \"terraform_data\" \"account\" {\n  input = \"123456789012\"\n}\n" + credentialCode(`
			type     = "aws.secrets_role"
			settings = { account_id = terraform_data.account.output }`),
		Check: fake.expect("account_id", credentialStateOf("account_id"), any("123456789012")),
	})
}

// An edit keeps the external ID, so the plan shows no change to the role that uses it.
func TestCredentialUpdateShowsTheExternalIDInThePlan(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(`
			type     = "aws.secrets_role"
			settings = { account_id = "111111111111" }`)},
		resource.TestStep{
			Config: credentialCode(`
				type     = "aws.secrets_role"
				settings = { account_id = "222222222222" }`),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(testCredential, tfjsonpath.New("computed").AtMapKey("external_id"), knownvalue.StringExact("random-external-id-1")),
			}},
		},
	)
}

func TestCredentialThatExistsOncePerTenantSaysToImportIt(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.secrets_role", nil, map[string]any{"account_id": "123456789012"})
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialCode(`
			type     = "aws.secrets_role"
			settings = { account_id = "123456789012" }`),
		ExpectError: regexp.MustCompile(`one per tenant[\s\S]*import it`),
	})
}

func TestCredentialThatDoesNotWorkYetIsSaved(t *testing.T) {
	for want, prepare := range map[string]func(*credentialFake){
		"needs_reinstall": func(f *credentialFake) { f.refusals = 1 },
		"unverified":      func(f *credentialFake) { f.unreachable = 1 },
		"verifying":       func(f *credentialFake) { f.pollsLeft = 1_000_000 },
	} {
		t.Run(want, func(t *testing.T) {
			fake := newCredentialFake(t)
			prepare(fake)
			credentialUnitTest(t, fake, resource.TestStep{
				Config:            credentialCode(credentialRole),
				ConfigStateChecks: []statecheck.StateCheck{credentialAttribute("status", knownvalue.StringExact(want))},
			})
		})
	}
}

// A provider's error can quote the secret that it refused.
func TestCredentialRefusalStaysOutOfTheState(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals, fake.refusal = 1, "Invalid token: example-token-Zq7RkP2v"
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialCode(credentialRole),
		Check: resource.ComposeTestCheckFunc(
			fake.expect("the reason", func(c *credentialFakeItem) any { return c.reason }, any("Invalid token: example-token-Zq7RkP2v")),
			credentialStateWithout("example-token-Zq7RkP2v"),
		),
	})
}

func TestCredentialCreateWaitsForTheVerification(t *testing.T) {
	fake := newCredentialFake(t)
	fake.pollsLeft = 3
	credentialUnitTest(t, fake, resource.TestStep{
		Config:            credentialCode(credentialRole),
		ConfigStateChecks: []statecheck.StateCheck{credentialAttribute("status", knownvalue.StringExact("active"))},
	})
}

func TestCredentialUpdateWaitsForTheVerification(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialRole)},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.pollsLeft = 3 }),
			Config: credentialCode(`
				type     = "aws.scan_role"
				settings = { account_ids = ["210987654321"] }`),
			ConfigStateChecks: []statecheck.StateCheck{credentialAttribute("status", knownvalue.StringExact("active"))},
		},
	)
}

func TestCredentialInUseIsNotDeleted(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialCode(credentialRole)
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

// credentialAccTest runs only with TF_ACC=1, against the tenant in the SUBIMAGE_
// variables.
func credentialAccTest(t *testing.T, steps ...resource.TestStep) {
	t.Helper()
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			for _, variable := range []string{"SUBIMAGE_ENDPOINT", "SUBIMAGE_CLIENT_ID", "SUBIMAGE_CLIENT_SECRET"} {
				if os.Getenv(variable) == "" {
					t.Fatalf("set %s to run this test", variable)
				}
			}
		},
		ProtoV6ProviderFactories: credentialProviders,
		Steps:                    steps,
	})
}

// credentialAccCode is a role in an account that doesn't exist. So the credential never
// works, and nothing uses it.
func credentialAccCode(name string) string {
	return credentialCode(fmt.Sprintf(`
		type     = "aws.scan_role"
		name     = %q
		settings = { account_ids = [" 123456789012"] }`, name))
}

func TestAccCredentialIsRenamedInPlace(t *testing.T) {
	name := "tf-acc-" + acctest.RandString(8)
	credentialAccTest(t,
		resource.TestStep{Config: credentialAccCode(name)},
		resource.TestStep{
			Config: credentialAccCode(name + "-renamed"), ConfigPlanChecks: credentialAction(plancheck.ResourceActionUpdate),
			Check: resource.TestCheckResourceAttr(testCredential, "name", name+"-renamed"),
		},
	)
}

func TestAccCredentialImportReadsTheCredential(t *testing.T) {
	credentialAccTest(t,
		resource.TestStep{Config: credentialAccCode("tf-acc-" + acctest.RandString(8))},
		resource.TestStep{
			ResourceName: testCredential, ImportState: true, ImportStateVerify: true,
			// The API returns the account without the space, and a verification can end in between.
			ImportStateVerifyIgnore: []string{"change_id", "settings", "status", "computed"},
		},
	)
}
