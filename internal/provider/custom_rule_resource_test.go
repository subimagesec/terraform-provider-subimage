package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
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

func TestCustomRuleCreateSavesEverySetting(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := `
		resource "subimage_custom_rule" "test" {
			id                           = "test-rule"
			name                         = "Test rule"
			description                  = "Finds test buckets."
			tags                         = ["zebra", "aws"]
			references                   = [{ title = "Guide", url = "https://example.com/guide" }]
			allow_community_contribution = true
			facts = [{
				id                  = "test-fact"
				name                = "Test bucket"
				description         = "A bucket with an invented name."
				cypher_query        = "MATCH (b:AWSS3Bucket) RETURN b.id AS id, b.name AS name LIMIT 10"
				cypher_visual_query = "MATCH (b:AWSS3Bucket) RETURN b LIMIT 10"
				asset_label         = "AWSS3Bucket"
				asset_id_field      = "id"
				identity_fields     = ["name", "id"]
				display_field       = "name"
			}]
		}
	`
	community := true
	want := api.CustomRuleRequest{
		Id:                         "test-rule",
		Name:                       "Test rule",
		Description:                "Finds test buckets.",
		Tags:                       &[]string{"aws", "zebra"},
		References:                 &[]api.CustomReferenceRequest{{Title: "Guide", Url: "https://example.com/guide"}},
		AllowCommunityContribution: &community,
		Facts: []api.CustomFactRequest{{
			Id:                "test-fact",
			Name:              "Test bucket",
			Description:       "A bucket with an invented name.",
			CypherQuery:       "MATCH (b:AWSS3Bucket) RETURN b.id AS id, b.name AS name LIMIT 10",
			CypherVisualQuery: "MATCH (b:AWSS3Bucket) RETURN b LIMIT 10",
			AssetLabel:        "AWSS3Bucket",
			AssetIdField:      "id",
			IdentityFields:    nullable.NewNullableWithValue([]string{"id", "name"}),
			DisplayField:      nullable.NewNullableWithValue("name"),
		}},
	}

	runCustomRuleTest(t, fake, resource.TestStep{
		Config: config,
		Check: func(*terraform.State) error {
			if got, _ := fake.rule("test-rule"); !reflect.DeepEqual(got, want) {
				return fmt.Errorf("the tenant holds %+v, want %+v", got, want)
			}
			return nil
		},
	})
}

func TestCustomRuleImportLeavesNothingToChange(t *testing.T) {
	config := customRule(`
		id                           = "test-rule"
		name                         = "Test rule"
		tags                         = ["aws"]
		references                   = [{ title = "Guide", url = "https://example.com/guide" }]
		allow_community_contribution = true
	`, `
		identity_fields = ["id"]
		display_field   = "name"
	`)

	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{Config: config},
		// Fails if the plan after the import holds a change.
		resource.TestStep{
			Config: config, ResourceName: "subimage_custom_rule.test",
			ImportState: true, ImportStateId: "test-rule", ImportStateKind: resource.ImportBlockWithID,
		},
	)
}

func TestCustomRuleNewNameUpdatesTheRule(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "test-rule"
			name = "Old name"
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "New name"
			`),
			ConfigPlanChecks: customRulePlan(plancheck.ResourceActionUpdate),
			Check:            fake.holds("test-rule", "New name"),
		},
	)
}

func TestCustomRuleRemovedSettingsGoBackToTheirDefaults(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{Config: customRule(`
			id                           = "test-rule"
			name                         = "Test rule"
			tags                         = ["aws"]
			references                   = [{ title = "Guide", url = "https://example.com/guide" }]
			allow_community_contribution = true
		`, `
			identity_fields = ["id"]
			display_field   = "name"
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "Test rule"
			`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("subimage_custom_rule.test", "tags.#", "0"),
				resource.TestCheckResourceAttr("subimage_custom_rule.test", "references.#", "0"),
				resource.TestCheckResourceAttr("subimage_custom_rule.test", "allow_community_contribution", "false"),
				resource.TestCheckNoResourceAttr("subimage_custom_rule.test", "facts.0.identity_fields.#"),
				resource.TestCheckNoResourceAttr("subimage_custom_rule.test", "facts.0.display_field"),
			),
		},
	)
}

func TestCustomRuleNewIDReplacesTheRule(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "old-rule"
			name = "Test rule"
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "new-rule"
				name = "Test rule"
			`),
			Check: resource.ComposeAggregateTestCheckFunc(fake.holds("new-rule", "Test rule"), fake.lacks("old-rule")),
		},
	)
}

func TestCustomRuleNewIDThatOnlyTheApplyKnowsReplacesTheRule(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "old-rule"
			name = "Test rule"
		`)},
		resource.TestStep{
			Config: `resource "terraform_data" "id" { input = "new-rule" }` + customRule(`
				id   = terraform_data.id.output
				name = "Test rule"
			`),
			Check: resource.ComposeAggregateTestCheckFunc(fake.holds("new-rule", "Test rule"), fake.lacks("old-rule")),
		},
	)
}

func TestCustomRuleDestroyDeletesTheRule(t *testing.T) {
	fake := newCustomRuleAPI(t)

	// The test ends with a destroy.
	runCustomRuleTest(t, fake, resource.TestStep{Config: customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)})

	if err := fake.lacks("test-rule")(nil); err != nil {
		t.Error(err)
	}
}

func TestCustomRuleExampleInTheDocs(t *testing.T) {
	example, err := os.ReadFile("../../examples/resources/subimage_custom_rule/resource.tf")
	if err != nil {
		t.Fatal(err)
	}

	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{Config: string(example)},
		resource.TestStep{ResourceName: "subimage_custom_rule.public_s3_buckets", ImportState: true, ImportStateId: "public-s3-buckets", ImportStateVerify: true},
	)
}

func TestCustomRuleChangedInTheUIIsRestored(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() { fake.rename("test-rule", "Changed in the UI") },
			Config:    config,
			Check:     fake.holds("test-rule", "Test rule"),
		},
	)
}

func TestCustomRuleDeletedInTheUIIsCreatedAgain(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() { fake.remove("test-rule") },
			Config:    config,
			Check:     fake.holds("test-rule", "Test rule"),
		},
	)
}

func TestCustomRuleDeletedInTheUICanBeDestroyed(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			Config: config, Destroy: true,
			ConfigPlanChecks: afterPlan(func() { fake.remove("test-rule") }),
		},
	)
}

func TestCustomRuleTagsInAnotherOrderAreNotAChange(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
		tags = ["a", "b"]
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig:        func() { fake.retag("test-rule", "b", "a") },
			Config:           config,
			ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestCustomRuleTagsInAnotherOrderDoNotStopAnUpdate(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "test-rule"
			name = "Old name"
			tags = ["a", "b"]
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "New name"
				tags = ["a", "b"]
			`),
			ConfigPlanChecks: afterPlan(func() { fake.retag("test-rule", "b", "a") }),
			Check:            fake.holds("test-rule", "New name"),
		},
	)
}

func TestCustomRuleChangedAfterThePlanIsNotOverwritten(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "test-rule"
			name = "Old name"
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "New name"
			`),
			ConfigPlanChecks: afterPlan(func() { fake.rename("test-rule", "Changed in the UI") }),
			ExpectError:      regexp.MustCompile("changed after the plan"),
		},
		// Nothing to do means that the tenant still holds this name.
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "Changed in the UI"
			`),
			ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestCustomRuleDeletedAfterThePlanStopsTheUpdate(t *testing.T) {
	fake := newCustomRuleAPI(t)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "test-rule"
			name = "Old name"
		`)},
		resource.TestStep{
			Config: customRule(`
				id   = "test-rule"
				name = "New name"
			`),
			ConfigPlanChecks: afterPlan(func() { fake.remove("test-rule") }),
			ExpectError:      regexp.MustCompile("deleted after the plan"),
		},
	)
}

func TestCustomRuleCreateWithALostAnswerKeepsTheNewRule(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.onCreate = func(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
		fake.rules[rule.Id] = rule
		hangUp(w)
		return true
	}

	runCustomRuleTest(t, fake, resource.TestStep{Config: customRule(`
		id   = "test-rule"
		name = "Test rule"
		tags = ["b", "a"]
	`, `identity_fields = ["name", "id"]`)})

	// A second create could fail, or make another rule.
	if fake.creates != 1 {
		t.Errorf("sent %d creates, want 1", fake.creates)
	}
}

func TestCustomRuleCreateThatNeverArrivedCanBeRepeated(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.onCreate = func(w http.ResponseWriter, _ api.CustomRuleRequest) bool {
		fake.onCreate = nil
		hangUp(w)
		return true
	}
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config, ExpectError: regexp.MustCompile("(?s)Can't tell whether.*terraform apply again")},
		resource.TestStep{Config: config, Check: fake.holds("test-rule", "Test rule")},
	)
}

func TestCustomRuleCreateWithALostAnswerDoesNotTakeSomebodyElsesRule(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.onCreate = func(w http.ResponseWriter, _ api.CustomRuleRequest) bool {
		fake.rules["test-rule"] = api.CustomRuleRequest{Id: "test-rule", Name: "Somebody else's rule"}
		hangUp(w)
		return true
	}

	runCustomRuleTest(t, fake, resource.TestStep{
		Config: customRule(`
			id   = "test-rule"
			name = "Test rule"
		`),
		ExpectError: regexp.MustCompile("(?s)is taken.*import"),
	})

	if err := fake.holds("test-rule", "Somebody else's rule")(nil); err != nil {
		t.Error(err)
	}
}

// Only a look before the create can tell that such a rule isn't the new one.
func TestCustomRuleCreateDoesNotTakeAnEqualRuleThatWasThereBefore(t *testing.T) {
	fake := newCustomRuleAPI(t)
	second := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)
	first := strings.Replace(second, `"test"`, `"first"`, 1)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: first},
		resource.TestStep{
			PreConfig: func() {
				fake.onCreate = func(w http.ResponseWriter, _ api.CustomRuleRequest) bool {
					hangUp(w)
					return true
				}
			},
			Config:      first + second,
			ExpectError: regexp.MustCompile("(?s)is taken.*import"),
		},
	)
}

func TestCustomRuleIDThatIsTakenDuringTheCreateIsRefused(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.onCreate = func(http.ResponseWriter, api.CustomRuleRequest) bool {
		fake.rules["test-rule"] = api.CustomRuleRequest{Id: "test-rule", Name: "Somebody else's rule"}
		return false
	}

	runCustomRuleTest(t, fake, resource.TestStep{
		Config: customRule(`
			id   = "test-rule"
			name = "Test rule"
		`),
		ExpectError: regexp.MustCompile("(?s)is taken.*import"),
	})

	if err := fake.holds("test-rule", "Somebody else's rule")(nil); err != nil {
		t.Error(err)
	}
}

func TestCustomRuleNewIDThatIsTakenKeepsBothRules(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.save(api.CustomRuleRequest{Id: "other-rule", Name: "Somebody else's rule"})
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			Config: customRule(`
				id   = "other-rule"
				name = "Test rule"
			`),
			ExpectError: regexp.MustCompile("(?s)is taken.*import"),
		},
		// Nothing to do means that the tenant still holds the old rule.
		resource.TestStep{Config: config, ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop)},
	)

	if err := fake.holds("other-rule", "Somebody else's rule")(nil); err != nil {
		t.Error(err)
	}
}

func TestCustomRuleNewIDOfABuiltInRuleKeepsTheOldRule(t *testing.T) {
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{Config: config},
		resource.TestStep{
			Config: customRule(`
				id   = "container_image_not_found"
				name = "Test rule"
			`),
			ExpectError: regexp.MustCompile(`(?s)built-in\s+rule\s+with\s+the\s+ID.*another\s+ID`),
		},
		// Nothing to do means that the tenant still holds the old rule.
		resource.TestStep{Config: config, ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop)},
	)
}

// The API doesn't find a built-in rule that is off, so no plan can stop here. The
// documentation gives this advice for it.
func TestCustomRuleCreateBeforeDestroyKeepsTheOldRuleWhenTheNewIDIsRefused(t *testing.T) {
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, newCustomRuleAPI(t),
		resource.TestStep{Config: config},
		resource.TestStep{
			Config: customRule(`
				id   = "mfa-missing"
				name = "Test rule"
				lifecycle { create_before_destroy = true }
			`),
			ExpectError: regexp.MustCompile(`conflicts\s+with\s+a\s+standard`),
		},
		// Nothing to do means that the tenant still holds the old rule.
		resource.TestStep{Config: config, ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop)},
	)
}

func TestCustomRuleCreateWithTheIDOfABuiltInRuleAsksForAnotherID(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config: customRule(`
			id   = "container_image_not_found"
			name = "Test rule"
		`),
		ExpectError: regexp.MustCompile(`(?s)Can't create the custom rule.*choose\s+a\s+different\s+ID`),
	})
}

func TestCustomRuleRefusalGivesTheReasonAndNoAssets(t *testing.T) {
	good := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)
	withoutLimit := strings.ReplaceAll(good, " LIMIT 10", "")

	for name, test := range map[string]struct {
		steps []resource.TestStep
		want  string
	}{
		"create": {[]resource.TestStep{{Config: withoutLimit}}, "Can't create the custom rule"},
		"update": {[]resource.TestStep{{Config: good}, {Config: withoutLimit}}, "Can't update the custom rule"},
	} {
		t.Run(name, func(t *testing.T) {
			var refusal string
			setCustomRuleTenant(t, newCustomRuleAPI(t))
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: customRuleProvider,
				Steps:                    test.steps,
				ErrorCheck: func(err error) error {
					refusal = err.Error()
					return nil
				},
			})

			if !strings.Contains(refusal, test.want) || !strings.Contains(refusal, "LIMIT clause") {
				t.Errorf("the error is %q, want %q and the reason", refusal, test.want)
			}
			if strings.Contains(refusal, "example-bucket") {
				t.Errorf("the error names an asset of the tenant: %s", refusal)
			}
		})
	}
}

func TestCustomRuleUpdateThatFailedButWasSavedLeavesNothingToChange(t *testing.T) {
	fake := newCustomRuleAPI(t)
	renamed := customRule(`
		id   = "test-rule"
		name = "New name"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: customRule(`
			id   = "test-rule"
			name = "Old name"
		`)},
		resource.TestStep{
			PreConfig: func() {
				fake.onUpdate = func(w http.ResponseWriter, rule api.CustomRuleRequest) bool {
					fake.rules[rule.Id] = rule
					refuseCustomRule(w, 500, "internal_error", "Something went wrong", nil)
					return true
				}
			},
			Config:      renamed,
			ExpectError: regexp.MustCompile(`(?s)may\s+have\s+saved\s+the\s+change.*terraform\s+plan`),
		},
		resource.TestStep{Config: renamed, ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop)},
	)
}

func TestCustomRuleFactsWithTheSameIDStopThePlan(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config:      customRuleWithFacts(testFact(`id = "a"`), testFact(`id = "b"`), testFact(`id = "a"`)),
		PlanOnly:    true,
		ExpectError: regexp.MustCompile(`(?s)Two facts have the same ID.*facts\[0\] and facts\[2\]`),
	})
}

func TestCustomRuleFactIDsThatOnlyTheApplyKnowsDoNotStopThePlan(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config: `resource "terraform_data" "id" { input = "a" }` +
			customRuleWithFacts(testFact(`id = "${terraform_data.id.output}-1"`), testFact(`id = "${terraform_data.id.output}-2"`)),
	})
}

func TestCustomRuleFactsThatGetTheSameIDStopTheApply(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config: `resource "terraform_data" "id" { input = "a" }` +
			customRuleWithFacts(testFact(`id = "a"`), testFact(`id = terraform_data.id.output`)),
		ExpectError: regexp.MustCompile("Two facts have the same ID"),
	})
}

func TestCustomRuleIsNotCreatedAgainInAnotherTenant(t *testing.T) {
	first, second := newCustomRuleAPI(t), newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, first,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig:   func() { t.Setenv("SUBIMAGE_ENDPOINT", second.URL) },
			Config:      config,
			ExpectError: regexp.MustCompile("belongs to another tenant"),
		},
		// Nothing to do means that the state still has the rule.
		resource.TestStep{
			PreConfig:        func() { t.Setenv("SUBIMAGE_ENDPOINT", first.URL) },
			Config:           config,
			ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop),
		},
	)

	if err := second.lacks("test-rule")(nil); err != nil {
		t.Error(err)
	}
}

func TestCustomRuleInAnOldTenantStopsThePlan(t *testing.T) {
	fake := newCustomRuleAPI(t)
	fake.old = true

	runCustomRuleTest(t, fake, resource.TestStep{
		Config: customRule(`
			id   = "test-rule"
			name = "Test rule"
		`),
		PlanOnly:    true,
		ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/findings/custom-rules`),
	})
}

func TestCustomRuleInAnOldTenantStaysInTheState(t *testing.T) {
	fake := newCustomRuleAPI(t)
	config := customRule(`
		id   = "test-rule"
		name = "Test rule"
	`)

	runCustomRuleTest(t, fake,
		resource.TestStep{Config: config},
		// Without its block, the rule is only read before its deletion is planned.
		resource.TestStep{
			PreConfig:   func() { fake.old = true },
			Config:      `provider "subimage" {}`,
			ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/findings/custom-rules`),
		},
		// Nothing to do means that the state still has the rule.
		resource.TestStep{
			PreConfig:        func() { fake.old = false },
			Config:           config,
			ConfigPlanChecks: customRulePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestCustomRuleSettingsThatStopThePlan(t *testing.T) {
	for name, test := range map[string]struct{ id, tags, factSettings, want string }{
		"reserved tag":        {"test-rule", `["Custom"]`, "", "(?i)none of"},
		"tag with a space":    {"test-rule", `["aws "]`, "", "start or end with a space"},
		"empty tag":           {"test-rule", `[""]`, "", "can't be empty"},
		"slash in the ID":     {"a/b", `[]`, "", "can't contain a slash"},
		"ID that goes up":     {"..", `[]`, "", "consist only of dots"},
		"no identity fields":  {"test-rule", `[]`, `identity_fields = []`, "at least 1"},
		"empty display field": {"test-rule", `[]`, `display_field = ""`, "at least 1"},
	} {
		t.Run(name, func(t *testing.T) {
			runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
				Config: customRule(`
					id   = "`+test.id+`"
					name = "Test rule"
					tags = `+test.tags+`
				`, test.factSettings),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

func TestCustomRuleWithoutFactsStopsThePlan(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config: customRuleWithFacts(), PlanOnly: true, ExpectError: regexp.MustCompile("at least 1"),
	})
}

func TestCustomRuleAssetLabelWithASpaceStopsThePlan(t *testing.T) {
	runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
		Config: customRuleWithFacts(`{
			id = "a", name = "a", description = "a", asset_label = "S3 bucket", asset_id_field = "id"
			cypher_query = "a", cypher_visual_query = "a"
		}`),
		PlanOnly:    true,
		ExpectError: regexp.MustCompile("must start with a letter"),
	})
}

func TestCustomRuleImportOfAnIDWithoutARule(t *testing.T) {
	for name, test := range map[string]struct{ id, want string }{
		"ID that no rule can have": {"..", "Not the ID of a custom rule"},
		"missing rule":             {"missing", "non-existent remote object"},
	} {
		t.Run(name, func(t *testing.T) {
			runCustomRuleTest(t, newCustomRuleAPI(t), resource.TestStep{
				Config: customRule(`
					id   = "test-rule"
					name = "Test rule"
				`),
				ResourceName: "subimage_custom_rule.test", ImportState: true, ImportStateId: test.id, ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

// TestAccCustomRule needs TF_ACC=1 and the SUBIMAGE_ environment variables of a
// test tenant. The tenant doesn't need any data.
func TestAccCustomRule(t *testing.T) {
	id := "tf-acc-" + acctest.RandString(10)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: customRuleProvider,
		Steps: []resource.TestStep{
			{Config: customRule(`
				id   = "`+id+`"
				name = "Old name"
				tags = ["zebra", "aws"]
			`, `identity_fields = ["name", "id"]`)},
			{ResourceName: "subimage_custom_rule.test", ImportState: true, ImportStateId: id, ImportStateVerify: true},
			{
				Config: customRule(`
					id   = "` + id + `"
					name = "New name"
				`),
				ConfigPlanChecks: customRulePlan(plancheck.ResourceActionUpdate),
			},
			{ResourceName: "subimage_custom_rule.test", ImportState: true, ImportStateId: id, ImportStateVerify: true},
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

// customRule adds the required settings that a test doesn't care about.
func customRule(settings string, factSettings ...string) string {
	return fmt.Sprintf(`
		resource "subimage_custom_rule" "test" {
			%s
			description = "Finds test buckets."
			facts       = [%s]
		}
	`, settings, testFact("id = \"test-fact\"\n"+strings.Join(factSettings, "\n")))
}

func customRuleWithFacts(facts ...string) string {
	return fmt.Sprintf(`
		resource "subimage_custom_rule" "test" {
			id          = "test-rule"
			name        = "Test rule"
			description = "Finds test buckets."
			facts       = [%s]
		}
	`, strings.Join(facts, ","))
}

func testFact(settings string) string {
	return fmt.Sprintf(`{
		%s
		name                = "Test bucket"
		description         = "A bucket with an invented name."
		cypher_query        = "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b.id AS id, b.name AS name LIMIT 10"
		cypher_visual_query = "MATCH (b:AWSS3Bucket) WHERE b.name = 'tf-acc-example' RETURN b LIMIT 10"
		asset_label         = "AWSS3Bucket"
		asset_id_field      = "id"
	}`, settings)
}

func customRulePlan(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("subimage_custom_rule.test", action)}}
}

// afterPlan runs a function between the plan of a step and its apply.
func afterPlan(run func()) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{planCheckFunc(run)}}
}

type planCheckFunc func()

func (run planCheckFunc) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	run()
}

// holds checks the tenant, and not the state.
func (f *customRuleAPI) holds(id, name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if rule, found := f.rule(id); !found || rule.Name != name {
			return fmt.Errorf("the tenant holds %s with the name %q (found: %t), want %q", id, rule.Name, found, name)
		}
		return nil
	}
}

func (f *customRuleAPI) lacks(id string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if _, found := f.rule(id); found {
			return fmt.Errorf("the tenant still holds %s", id)
		}
		return nil
	}
}
