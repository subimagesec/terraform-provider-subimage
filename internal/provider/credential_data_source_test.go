package provider

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

func credentialDataCode(arguments string) string {
	return "data \"subimage_credential\" \"test\" {\n" + arguments + "\n}\n"
}

func credentialSetupCode(arguments string) string {
	return "data \"subimage_credential_setup\" \"test\" {\n" + arguments + "\n}\n"
}

func TestCredentialDataSource(t *testing.T) {
	fake := newCredentialFake(t)
	for _, name := range []any{"One", "Two", "Two", nil, "Five"} {
		fake.add("aws.scan_role", name, map[string]any{"account_ids": []any{"123456789012"}, "management_account_ids": []any{}, "verification_note": nil})
	}
	app := fake.add("github.app", "App", map[string]any{"login": "example"})
	app.unverified, app.verified = true, false
	keeps := func(name string, value knownvalue.Check) statecheck.StateCheck {
		return statecheck.ExpectKnownValue("data.subimage_credential.test", tfjsonpath.New(name), value)
	}
	credentialUnitTest(t, nil,
		resource.TestStep{
			Config: credentialDataCode(`id = "cred_1"`),
			ConfigStateChecks: []statecheck.StateCheck{
				keeps("type", knownvalue.StringExact("aws.scan_role")),
				keeps("name", knownvalue.StringExact("One")),
				keeps("settings", knownvalue.ObjectExact(map[string]knownvalue.Check{
					"account_ids": knownvalue.TupleExact([]knownvalue.Check{knownvalue.StringExact("123456789012")}), "management_account_ids": knownvalue.TupleExact(nil),
				})),
				keeps("computed", knownvalue.ObjectExact(map[string]knownvalue.Check{})),
				keeps("status", knownvalue.StringExact("active")),
			},
		},
		// The credential is on the last page of the list.
		resource.TestStep{
			Config:            credentialDataCode("type = \"aws.scan_role\"\nname = \"Five\""),
			ConfigStateChecks: []statecheck.StateCheck{keeps("id", knownvalue.StringExact("cred_5"))},
		},
		resource.TestStep{
			Config: credentialDataCode(`type = "github.app"`),
			ConfigStateChecks: []statecheck.StateCheck{
				keeps("id", knownvalue.StringExact("cred_6")), keeps("status", knownvalue.StringExact("unverified")),
			},
		},
		resource.TestStep{
			Config:      credentialDataCode("type = \"aws.scan_role\"\nname = \"Two\""),
			ExpectError: regexp.MustCompile(`Several credentials match[\s\S]*cred_2[\s\S]*cred_3`),
		},
		resource.TestStep{Config: credentialDataCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile(`has\s+5\s+credentials`)},
		resource.TestStep{Config: credentialDataCode("type = \"aws.scan_role\"\nname = \"two\""), ExpectError: regexp.MustCompile("Credential not found")},
		resource.TestStep{Config: credentialDataCode(`id = "cred_9"`), ExpectError: regexp.MustCompile("Credential not found")},
		resource.TestStep{Config: credentialDataCode(`type = "aws.scan_rol"`), ExpectError: regexp.MustCompile("Unknown credential type")},
		resource.TestStep{Config: credentialDataCode(""), ExpectError: regexp.MustCompile("Which credential")},
		resource.TestStep{Config: credentialDataCode("id = \"cred_1\"\ntype = \"aws.scan_role\""), ExpectError: regexp.MustCompile("Too many arguments")},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.odd = "GET credentials" }),
			Config:    credentialDataCode(`type = "github.app"`), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content`),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = true }),
			Config:    credentialDataCode(`id = "cred_1"`), ExpectError: regexp.MustCompile("needs a newer version"),
		},
	)
}

// An argument that Terraform doesn't know during the plan can still turn out to be null.
func TestCredentialDataSourceWithConditionalArguments(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "One", map[string]any{"account_ids": []any{}, "management_account_ids": []any{}})
	// Each step replaces the resource, so its output is unknown in each plan.
	code := func(byID bool, id, credentialType string) string {
		return fmt.Sprintf("resource \"terraform_data\" \"by_id\" {\n  input            = %t\n  triggers_replace = %q\n}\nlocals {\n  by_id = terraform_data.by_id.output\n}\n", byID, id+credentialType) +
			credentialDataCode("id = "+id+"\ntype = "+credentialType)
	}
	const id, credentialType = `local.by_id ? "cred_1" : null`, `local.by_id ? null : "aws.scan_role"`
	found := resource.ComposeTestCheckFunc(
		resource.TestCheckResourceAttr("data.subimage_credential.test", "id", "cred_1"),
		resource.TestCheckResourceAttr("data.subimage_credential.test", "type", "aws.scan_role"),
	)
	credentialUnitTest(t, nil,
		resource.TestStep{Config: code(true, id, credentialType), Check: found},
		resource.TestStep{Config: code(false, id, credentialType), Check: found},
		resource.TestStep{Config: code(true, id, `local.by_id ? "aws.scan_role" : null`), ExpectError: regexp.MustCompile("Too many arguments")},
		resource.TestStep{Config: code(false, id, `local.by_id ? "aws.scan_role" : null`), ExpectError: regexp.MustCompile("Which credential")},
	)
}

func TestCredentialSetupDataSource(t *testing.T) {
	fake := newCredentialFake(t)
	keeps := func(name string, value knownvalue.Check) statecheck.StateCheck {
		return statecheck.ExpectKnownValue("data.subimage_credential_setup.test", tfjsonpath.New(name), value)
	}
	credentialUnitTest(t, nil,
		resource.TestStep{
			Config: credentialSetupCode(`type = "aws.scan_role"`),
			ConfigStateChecks: []statecheck.StateCheck{
				keeps("values", knownvalue.MapExact(map[string]knownvalue.Check{
					"trusted_principal": knownvalue.StringExact("arn:aws:iam::123456789012:root"), "role_name": knownvalue.StringExact("ExampleScan"),
				})),
				keeps("uses", knownvalue.MapPartial(map[string]knownvalue.Check{"role_name": knownvalue.StringExact("Use role_name")})),
				keeps("missing", knownvalue.Null()),
				keeps("instructions", knownvalue.StringExact("# Set up aws.scan_role")),
			},
		},
		resource.TestStep{
			Config: credentialSetupCode("type = \"aws.bucket_role\"\nsettings = { purpose = \"bbot\" }"),
			ConfigStateChecks: []statecheck.StateCheck{keeps("values", knownvalue.MapExact(map[string]knownvalue.Check{
				"trusted_principal": knownvalue.StringExact("arn:aws:iam::123456789012:root"), "role_name": knownvalue.StringExact("ExampleBbot"),
				"external_id": knownvalue.StringExact("example-bbot"),
			}))},
		},
		resource.TestStep{
			Config:            credentialSetupCode(`type = "gcp.gke_workload"`),
			ConfigStateChecks: []statecheck.StateCheck{keeps("missing", knownvalue.StringExact("This deployment doesn't run on GKE."))},
		},
		resource.TestStep{Config: credentialSetupCode(`type = "aws.bucket_role"`), ExpectError: regexp.MustCompile(`depend\s+on\s+purpose[\s\S]*bbot,\s+semgrep`)},
		resource.TestStep{Config: credentialSetupCode("type = \"aws.bucket_role\"\nsettings = { purpose = \"other\" }"), ExpectError: regexp.MustCompile(`Use\s+one\s+of:\s+bbot,\s+semgrep`)},
		resource.TestStep{Config: credentialSetupCode("type = \"aws.scan_role\"\nsettings = { purpose = \"bbot\" }"), ExpectError: regexp.MustCompile(`no\s+value\s+that\s+depends\s+on\s+purpose`)},
		resource.TestStep{Config: credentialSetupCode(`type = "aws.nothing"`), ExpectError: regexp.MustCompile("Unknown credential type")},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.odd = "GET credentials/types/{id}/setup" }),
			Config:    credentialSetupCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile(`without\s+the\s+expected\s+content`),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = true }),
			Config:    credentialSetupCode(`type = "aws.scan_role"`), ExpectError: regexp.MustCompile("needs a newer version"),
		},
	)
}

func TestCredentialSetupValuesWithSeveralSettings(t *testing.T) {
	value := func(key, value string, when map[string]string) api.SetupValue {
		return api.SetupValue{Key: key, Value: value, When: &when}
	}
	all := []api.SetupValue{
		value("role_name", "basic", map[string]string{"purpose": "basic"}),
		value("role_name", "east", map[string]string{"purpose": "advanced", "region": "east"}),
		value("role_name", "west", map[string]string{"purpose": "advanced", "region": "west"}),
		{Key: "principal", Value: "example"},
	}
	for name, test := range map[string]struct {
		all           []api.SetupValue
		given         map[string]string
		role, problem string
	}{
		"a setting that isn't needed": {all, map[string]string{"purpose": "basic"}, "basic", ""},
		"both settings":               {all, map[string]string{"purpose": "advanced", "region": "west"}, "west", ""},
		"a setting that's missing":    {all, map[string]string{"purpose": "advanced"}, "", "to one of: east, west"},
		"two values for one key":      {append(slices.Clone(all), value("role_name", "other", nil)), map[string]string{"purpose": "basic"}, "", "two values for role_name"},
	} {
		t.Run(name, func(t *testing.T) {
			values, _, problem := credentialSetupValues(test.all, test.given)
			if test.problem != "" {
				if !strings.Contains(problem, test.problem) {
					t.Fatalf("problem = %q, want %q", problem, test.problem)
				}
				return
			}
			if problem != "" || len(values) != 2 || !values["role_name"].Equal(types.StringValue(test.role)) {
				t.Fatalf("values = %v, problem = %q, want the role %q", values, problem, test.role)
			}
		})
	}
}
