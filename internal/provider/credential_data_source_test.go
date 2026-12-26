package provider

import (
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func credentialDataCode(arguments string) string {
	return "data \"subimage_credential\" \"test\" {\n" + arguments + "\n}\n"
}

func credentialDataAttribute(name string, value knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue("data.subimage_credential.test", tfjsonpath.New(name), value)
}

func credentialSetupCode(arguments string) string {
	return "data \"subimage_credential_setup\" \"test\" {\n" + arguments + "\n}\n"
}

func credentialSetupAttribute(name string, value knownvalue.Check) statecheck.StateCheck {
	return statecheck.ExpectKnownValue("data.subimage_credential_setup.test", tfjsonpath.New(name), value)
}

// addRole makes a credential for a test where only its name matters.
func (f *credentialFake) addRole(name string) *credentialFakeItem {
	return f.add("aws.scan_role", name, map[string]any{"account_ids": []any{"123456789012"}})
}

func TestCredentialDataSourceReadsACredentialByItsID(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "Example", map[string]any{"account_ids": []any{"123456789012"}, "organization_root_ids": map[string]any{"123456789012": "r-example"}})
	fake.addRole("Another")
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`id = "cred_1"`),
		ConfigStateChecks: []statecheck.StateCheck{
			credentialDataAttribute("type", knownvalue.StringExact("aws.scan_role")),
			credentialDataAttribute("name", knownvalue.StringExact("Example")),
			credentialDataAttribute("status", knownvalue.StringExact("active")),
			credentialDataAttribute("settings", knownvalue.ObjectExact(map[string]knownvalue.Check{
				"account_ids":            knownvalue.TupleExact([]knownvalue.Check{knownvalue.StringExact("123456789012")}),
				"management_account_ids": knownvalue.TupleExact(nil),
			})),
			credentialDataAttribute("computed", knownvalue.ObjectExact(map[string]knownvalue.Check{
				"organization_account_ids": knownvalue.TupleExact(nil),
				"organization_root_ids":    knownvalue.ObjectExact(map[string]knownvalue.Check{"123456789012": knownvalue.StringExact("r-example")}),
			})),
		},
	})
}

func TestCredentialDataSourceFindsTheOnlyCredentialOfAType(t *testing.T) {
	fake := newCredentialFake(t)
	fake.addRole("Example")
	fake.add("github.app", "App", map[string]any{})
	credentialUnitTest(t, nil, resource.TestStep{
		Config:            credentialDataCode(`type = "github.app"`),
		ConfigStateChecks: []statecheck.StateCheck{credentialDataAttribute("id", knownvalue.StringExact("cred_2"))},
	})
}

func TestCredentialDataSourceFindsACredentialByItsName(t *testing.T) {
	fake := newCredentialFake(t)
	fake.addRole("One")
	fake.addRole("Two")
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`
			type = "aws.scan_role"
			name = "Two"`),
		ConfigStateChecks: []statecheck.StateCheck{credentialDataAttribute("id", knownvalue.StringExact("cred_2"))},
	})
}

// A page has 100 credentials, in the order of their IDs as text. So cred_99 is the last
// of 101.
func TestCredentialDataSourceFindsACredentialOnTheSecondPage(t *testing.T) {
	fake := newCredentialFake(t)
	for range 101 {
		fake.addRole("Another")
	}
	fake.credentials["cred_99"].name = "Example"
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`
			type = "aws.scan_role"
			name = "Example"`),
		ConfigStateChecks: []statecheck.StateCheck{credentialDataAttribute("id", knownvalue.StringExact("cred_99"))},
	})
}

func TestCredentialDataSourceWithSeveralMatchesListsThem(t *testing.T) {
	fake := newCredentialFake(t)
	fake.addRole("One")
	fake.addRole("Two")
	fake.addRole("Two")
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`
			type = "aws.scan_role"
			name = "Two"`),
		ExpectError: regexp.MustCompile(`has\s+2\s+credentials[\s\S]*- cred_2 \(Two\)\s+- cred_3 \(Two\)`),
	})
}

func TestCredentialDataSourceWithWrongArgumentsIsAnError(t *testing.T) {
	for name, test := range map[string]struct{ code, want string }{
		"an ID that doesn't exist":    {`id = "cred_9"`, `no\s+credential\s+with\s+the\s+ID\s+cred_9`},
		"a name in another case":      {"type = \"aws.scan_role\"\nname = \"example\"", `no\s+credential\s+of\s+the\s+type\s+aws\.scan_role\s+with\s+the\s+name\s+"example"`},
		"a type without a credential": {`type = "github.app"`, `no\s+credential\s+of\s+the\s+type\s+github\.app`},
		"a type that's misspelled":    {`type = "aws.scan_rol"`, `Unknown credential type[\s\S]*aws\.scan_role`},
		"neither an ID nor a type":    {``, `Which credential`},
		"both an ID and a type":       {"id = \"cred_1\"\ntype = \"aws.scan_role\"", `Too many arguments`},
		"both an ID and a name":       {"id = \"cred_1\"\nname = \"Example\"", `Too many arguments`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			fake.addRole("Example")
			credentialUnitTest(t, nil, resource.TestStep{Config: credentialDataCode(test.code), ExpectError: regexp.MustCompile(test.want)})
		})
	}
}

func TestCredentialDataSourceAcceptsAnArgumentThatTurnsOutToBeNull(t *testing.T) {
	for name, code := range map[string]string{
		"the type": `
			id   = local.no ? null : "cred_1"
			type = local.no ? "aws.scan_role" : null`,
		"the ID": `
			id   = local.no ? "cred_1" : null
			type = local.no ? null : "aws.scan_role"`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			fake.addRole("Example")
			credentialUnitTest(t, nil, resource.TestStep{
				Config:            credentialUnknownNo + credentialDataCode(code),
				ConfigStateChecks: []statecheck.StateCheck{credentialDataAttribute("name", knownvalue.StringExact("Example"))},
			})
		})
	}
}

func TestCredentialDataSourceFindsAMistakeKnownOnlyDuringTheApply(t *testing.T) {
	for want, code := range map[string]string{
		"Too many arguments": `
			id   = local.no ? null : "cred_1"
			type = local.no ? null : "aws.scan_role"`,
		"Which credential": `
			id   = local.no ? "cred_1" : null
			type = local.no ? "aws.scan_role" : null`,
	} {
		t.Run(want, func(t *testing.T) {
			fake := newCredentialFake(t)
			fake.addRole("Example")
			credentialUnitTest(t, nil, resource.TestStep{Config: credentialUnknownNo + credentialDataCode(code), ExpectError: regexp.MustCompile(want)})
		})
	}
}

// A provider's error can quote the secret that it refused.
func TestCredentialDataSourceKeepsTheRefusalOutOfTheState(t *testing.T) {
	fake := newCredentialFake(t)
	fake.addRole("Example").state["verification_note"] = "Invalid token: example-token-Zq7RkP2v"
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`id = "cred_1"`),
		Check:  credentialStateWithout("example-token-Zq7RkP2v"),
	})
}

func TestCredentialDataSourceWithAnUnexpectedAnswerIsAnError(t *testing.T) {
	fake := newCredentialFake(t)
	fake.addRole("Example")
	fake.odd = "GET credentials"
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content`),
	})
}

func TestCredentialDataSourceNeedsAVersionOfSubimageWithCredentials(t *testing.T) {
	fake := newCredentialFake(t)
	fake.old = true
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialDataCode(`id = "cred_1"`), ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/credentials`),
	})
}

func TestCredentialSetupHasTheValuesAndTheInstructions(t *testing.T) {
	newCredentialFake(t)
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`type = "aws.scan_role"`),
		ConfigStateChecks: []statecheck.StateCheck{
			credentialSetupAttribute("values", knownvalue.MapExact(map[string]knownvalue.Check{
				"trusted_principal": knownvalue.StringExact("arn:aws:iam::123456789012:root"),
				"role_name":         knownvalue.StringExact("ExampleScan"),
				"deploy_role":       knownvalue.StringExact("https://example.com/deploy"),
			})),
			credentialSetupAttribute("uses", knownvalue.MapPartial(map[string]knownvalue.Check{"role_name": knownvalue.StringExact("Use role_name")})),
			credentialSetupAttribute("missing", knownvalue.Null()),
			credentialSetupAttribute("instructions", knownvalue.StringExact("# Set up aws.scan_role")),
		},
	})
}

func TestCredentialSetupHasOnlyTheValuesForTheSettings(t *testing.T) {
	newCredentialFake(t)
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`
			type     = "aws.bucket_role"
			settings = { purpose = "bbot" }`),
		ConfigStateChecks: []statecheck.StateCheck{credentialSetupAttribute("values", knownvalue.MapExact(map[string]knownvalue.Check{
			"trusted_principal": knownvalue.StringExact("arn:aws:iam::123456789012:root"),
			"role_name":         knownvalue.StringExact("ExampleBbot"),
			"external_id":       knownvalue.StringExact("example-bbot"),
		}))},
	})
}

// One role needs only a purpose, and the others also need a region.
func credentialSetupBySeveralSettings() []any {
	return []any{
		credentialFakeSetupValue("role_name", "basic", map[string]any{"purpose": "basic"}),
		credentialFakeSetupValue("role_name", "east", map[string]any{"purpose": "advanced", "region": "east"}),
		credentialFakeSetupValue("role_name", "west", map[string]any{"purpose": "advanced", "region": "west"}),
	}
}

func TestCredentialSetupChoosesByEverySettingOfAValue(t *testing.T) {
	for want, settings := range map[string]string{
		"basic": `{ purpose = "basic" }`,
		"west":  `{ purpose = "advanced", region = "west" }`,
	} {
		t.Run(want, func(t *testing.T) {
			fake := newCredentialFake(t)
			fake.setupValues = credentialSetupBySeveralSettings()
			credentialUnitTest(t, nil, resource.TestStep{
				Config:            credentialSetupCode("type = \"aws.bucket_role\"\nsettings = " + settings),
				ConfigStateChecks: []statecheck.StateCheck{credentialSetupAttribute("values", knownvalue.MapExact(map[string]knownvalue.Check{"role_name": knownvalue.StringExact(want)}))},
			})
		})
	}
}

func TestCredentialSetupNamesASecondSettingThatIsMissing(t *testing.T) {
	fake := newCredentialFake(t)
	fake.setupValues = credentialSetupBySeveralSettings()
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`
			type     = "aws.bucket_role"
			settings = { purpose = "advanced" }`),
		ExpectError: regexp.MustCompile(`depend\s+on\s+region[\s\S]*to\s+one\s+of:\s+east,\s+west`),
	})
}

func TestCredentialSetupWithTwoValuesForOneKeyIsAnError(t *testing.T) {
	fake := newCredentialFake(t)
	fake.setupValues = []any{
		credentialFakeSetupValue("role_name", "one", map[string]any{}),
		credentialFakeSetupValue("role_name", "two", map[string]any{}),
	}
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`type = "aws.bucket_role"`), ExpectError: regexp.MustCompile(`two\s+values\s+for\s+role_name`),
	})
}

func TestCredentialSetupSaysWhySomeValuesAreMissing(t *testing.T) {
	newCredentialFake(t)
	credentialUnitTest(t, nil, resource.TestStep{
		Config:            credentialSetupCode(`type = "aws.secrets_role"`),
		ConfigStateChecks: []statecheck.StateCheck{credentialSetupAttribute("missing", knownvalue.StringExact("Subimage can't read its own identity."))},
	})
}

func TestCredentialSetupWithWrongArgumentsIsAnError(t *testing.T) {
	for name, test := range map[string]struct{ code, want string }{
		"a setting that's missing":        {`type = "aws.bucket_role"`, `depend\s+on\s+purpose[\s\S]*bbot,\s+semgrep`},
		"a value that doesn't exist":      {"type = \"aws.bucket_role\"\nsettings = { purpose = \"other\" }", `Use\s+one\s+of:\s+bbot,\s+semgrep`},
		"a setting that changes no value": {"type = \"aws.scan_role\"\nsettings = { purpose = \"bbot\" }", `no\s+value\s+that\s+depends\s+on\s+purpose`},
		"a type that doesn't exist":       {`type = "aws.nothing"`, `Unknown credential type`},
	} {
		t.Run(name, func(t *testing.T) {
			newCredentialFake(t)
			credentialUnitTest(t, nil, resource.TestStep{Config: credentialSetupCode(test.code), ExpectError: regexp.MustCompile(test.want)})
		})
	}
}

func TestCredentialSetupWithAnUnexpectedAnswerIsAnError(t *testing.T) {
	fake := newCredentialFake(t)
	fake.odd = "GET credentials/types/{id}/setup"
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content`),
	})
}

func TestCredentialSetupNeedsAVersionOfSubimageWithCredentials(t *testing.T) {
	fake := newCredentialFake(t)
	fake.old = true
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialSetupCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/credentials`),
	})
}

func TestAccCredentialDataSourcesReadTheTenant(t *testing.T) {
	credentialAccTest(t, resource.TestStep{
		Config: credentialAccCode("tf-acc-"+acctest.RandString(8)) +
			credentialDataCode("id = subimage_credential.test.id") +
			credentialSetupCode(`type = "aws.scan_role"`),
		Check: resource.ComposeTestCheckFunc(
			resource.TestCheckResourceAttrPair("data.subimage_credential.test", "name", testCredential, "name"),
			resource.TestCheckResourceAttr("data.subimage_credential.test", "settings.account_ids.0", "123456789012"),
			resource.TestCheckResourceAttrSet("data.subimage_credential_setup.test", "values.role_name"),
		),
	})
}
