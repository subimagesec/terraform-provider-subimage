package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

const configurationAddress = "subimage_configuration.test"

var configurationProviders = map[string]func() (tfprotov6.ProviderServer, error){
	"subimage": providerserver.NewProtocol6WithError(New("test")()),
}

// run applies the steps with real Terraform, then destroys what is left. After each
// step, the test framework plans again, and fails when that plan isn't empty.
func (f *configurationFake) run(steps ...resource.TestStep) {
	f.t.Helper()
	resource.UnitTest(f.t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"subimage": func() (tfprotov6.ProviderServer, error) {
				server, err := configurationProviders["subimage"]()
				return configurationServer{server, f}, err
			},
		},
		AdditionalCLIOptions: &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: f.noRefresh}},
		Steps:                steps,
		CheckDestroy: func(*terraform.State) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.configurations) > 0 {
				return fmt.Errorf("%d configurations are left", len(f.configurations))
			}
			return nil
		},
	})
}

// check runs assertions on the fake after a step.
func (f *configurationFake) check(assert func()) resource.TestCheckFunc {
	return func(*terraform.State) error { assert(); return nil }
}

// saved checks a field of the only configuration in the tenant after a step.
func (f *configurationFake) saved(field, want string) resource.TestCheckFunc {
	return f.check(func() { f.wantSaved(f.only().id, field, want) })
}

// savedSettings checks some settings of the only configuration after a step.
func (f *configurationFake) savedSettings(want string) resource.TestCheckFunc {
	return f.check(func() {
		f.t.Helper()
		var settings map[string]any
		if err := json.Unmarshal([]byte(want), &settings); err != nil {
			f.t.Fatal(err)
		}
		state := f.only().state
		for name, value := range settings {
			if !reflect.DeepEqual(state[name], value) {
				f.t.Errorf("%s is %v, want %v", name, state[name], value)
			}
		}
	})
}

func (f *configurationFake) wantSaved(id, field, want string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := json.Marshal(f.view(f.configurations[id])[field])
	if err != nil {
		f.t.Fatal(err)
	}
	var gotValue, wantValue any
	if err := json.Unmarshal(raw, &gotValue); err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		f.t.Fatal(err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		f.t.Errorf("%s of %s is %s, want %s", field, id, raw, want)
	}
}

func configurationCode(typeID, arguments string) string {
	return fmt.Sprintf("resource \"subimage_configuration\" \"test\" {\n  type = %q\n%s\n}\n", typeID, arguments)
}

func rewritingCode(arguments string) string { return configurationCode(rewritingType, arguments) }

// clustersCode lists the clusters that are the keys of the outposts.
func clustersCode(outposts string) string {
	return configurationCode("kubernetes.self_managed", fmt.Sprintf(`
  settings           = { clusters = [for name in keys({%s}) : { name = name }] }
  target_outpost_ids = {%s}`, outposts, outposts))
}

// addOutposts makes outpost-alpha for the cluster alpha, and so on.
func (f *configurationFake) addOutposts(clusters ...string) {
	for _, cluster := range clusters {
		f.outposts["outpost-"+cluster] = cluster
	}
}

func planned(actions ...plancheck.PlanCheck) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: actions}
}

// configurationAfterPlan runs between the plan and the apply. The refresh at the start of a
// plan would find the change first.
type configurationAfterPlan func()

func (change configurationAfterPlan) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	change()
}

// noConfiguration has no configuration in it, so Terraform deletes the one in the state.
const noConfiguration = `resource "terraform_data" "other" {}`

var (
	noChanges = planned(plancheck.ExpectEmptyPlan())
	anUpdate  = planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionUpdate))
)

func TestConfigurationPlanChangesOnlyTheClusterThatChanged(t *testing.T) {
	const others = `"alpha": "outpost-alpha", "bravo": "outpost-bravo", "charlie": "outpost-charlie", "delta": "outpost-delta", "echo": "outpost-echo", "foxtrot": "outpost-foxtrot", "golf": "outpost-golf"`
	for name, test := range map[string]struct{ before, after string }{
		"a cluster is added":          {others, others + `, "hotel": "outpost-hotel"`},
		"a cluster gets another one":  {others + `, "hotel": "outpost-hotel"`, others + `, "hotel": "outpost-hotel-2"`},
		"a cluster and outpost leave": {others + `, "hotel": "outpost-hotel"`, others},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.addOutposts("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel")
			fake.outposts["outpost-hotel-2"] = "hotel"
			fake.run(
				resource.TestStep{Config: clustersCode(test.before)},
				resource.TestStep{
					Config:           clustersCode(test.after),
					ConfigPlanChecks: planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionUpdate), onlyClusterChanges("hotel")),
					Check:            fake.saved("target_outpost_ids", "{"+test.after+"}"),
				},
			)
		})
	}
}

// onlyClusterChanges fails when the plan touches the outpost of another cluster.
type onlyClusterChanges string

func (cluster onlyClusterChanges) CheckPlan(_ context.Context, request plancheck.CheckPlanRequest, response *plancheck.CheckPlanResponse) {
	for _, change := range request.Plan.ResourceChanges {
		before, _ := change.Change.Before.(map[string]any)["target_outpost_ids"].(map[string]any)
		after, _ := change.Change.After.(map[string]any)["target_outpost_ids"].(map[string]any)
		for name := range mergeKeys(before, after) {
			if before[name] != after[name] && name != string(cluster) {
				response.Error = fmt.Errorf("the plan changes %s", name)
			}
		}
		if before[string(cluster)] == after[string(cluster)] {
			response.Error = fmt.Errorf("the plan doesn't change %s", cluster)
		}
	}
}

// Subimage raises the revision once for each request that changes something. In two
// requests, a run could start between them, and delete the data of a cluster.
func TestConfigurationChangesClustersAndOutpostsAtOnce(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	fake.run(
		resource.TestStep{Config: clustersCode(`"alpha": "outpost-alpha"`)},
		resource.TestStep{
			Config: clustersCode(`"bravo": "outpost-bravo"`),
			Check: resource.ComposeTestCheckFunc(
				fake.saved("state", `{"clusters": [{"name": "bravo"}]}`),
				fake.saved("target_outpost_ids", `{"bravo": "outpost-bravo"}`),
				fake.saved("revision", `2`),
			),
		},
	)
}

func TestConfigurationClearsOutpostsThatLeaveTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	fake.run(
		resource.TestStep{Config: clustersCode(`"alpha": "outpost-alpha"`)},
		resource.TestStep{
			Config: configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`),
			Check: resource.ComposeTestCheckFunc(
				fake.saved("state", `{"clusters": [{"name": "alpha"}]}`),
				fake.saved("target_outpost_ids", `{}`),
			),
		},
	)
}

func TestConfigurationIgnoresOutpostsThatAreNotInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	code := configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`)
	fake.run(
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"target_outpost_ids": {"alpha": "outpost-alpha"}}`) },
			Config:           code,
			ConfigPlanChecks: noChanges,
		},
	)
}

func TestConfigurationRestoresAnOutpostRemovedOutsideTerraform(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	code := clustersCode(`"alpha": "outpost-alpha", "bravo": "outpost-bravo"`)
	fake.run(
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"target_outpost_ids": {"alpha": "outpost-alpha"}}`) },
			Config:           code,
			ConfigPlanChecks: anUpdate,
			Check:            fake.saved("target_outpost_ids", `{"alpha": "outpost-alpha", "bravo": "outpost-bravo"}`),
		},
	)
}

func TestConfigurationIgnoresAnotherOrderOfClustersInTheCode(t *testing.T) {
	newConfigurationFake(t).run(
		resource.TestStep{Config: configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }`)},
		resource.TestStep{
			Config:           configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "bravo" }, { name = "alpha" }] }`),
			ConfigPlanChecks: noChanges,
		},
	)
}

func TestConfigurationIgnoresAnotherOrderOfClustersInSubimage(t *testing.T) {
	fake := newConfigurationFake(t)
	code := configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }`)
	fake.run(
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"state": {"clusters": [{"name": "bravo"}, {"name": "alpha"}]}}`) },
			Config:           code,
			ConfigPlanChecks: noChanges,
		},
	)
}

// The names differ from the state, although each of them is in it.
func TestConfigurationShowsWhySubimageRefusesAClusterListedTwice(t *testing.T) {
	newConfigurationFake(t).run(
		resource.TestStep{Config: configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }`)},
		resource.TestStep{
			Config:      configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }, { name = "alpha" }] }`),
			ExpectError: regexp.MustCompile(`alpha\s+is\s+listed\s+twice`),
		},
	)
}

func TestConfigurationPlansAChangeInsideASetting(t *testing.T) {
	for name, test := range map[string]struct{ before, after string }{
		"another order of a list":       {`settings = { regions = ["eu-west", "us-east"] }`, `settings = { regions = ["us-east", "eu-west"] }`},
		"another value than a default":  {`settings = { filters = [{ name = "example" }] }`, `settings = { filters = [{ name = "example", strict = true }] }`},
		"a value that isn't in another": {`settings = { filters = [{ name = "example" }] }`, `settings = { filters = [{ name = "other" }] }`},
	} {
		t.Run(name, func(t *testing.T) {
			newConfigurationFake(t).run(
				resource.TestStep{Config: rewritingCode(test.before)},
				resource.TestStep{Config: rewritingCode(test.after), ConfigPlanChecks: anUpdate},
			)
		})
	}
}

func TestConfigurationIgnoresADefaultAddedInsideASetting(t *testing.T) {
	newConfigurationFake(t).run(
		resource.TestStep{Config: rewritingCode(`settings = { filters = [{ name = "example" }] }`)},
		resource.TestStep{Config: rewritingCode(`settings = { filters = [{ name = "example", strict = false }] }`), ConfigPlanChecks: noChanges},
	)
}

func TestConfigurationKeepsTheCodesFormOfASettingThatSubimageRewrites(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(resource.TestStep{
		Config: rewritingCode(`settings = { regions = ["US-East", "eu-west"], filters = [{ name = "example" }], domain = "Example.COM" }`),
		ConfigStateChecks: []statecheck.StateCheck{
			statecheck.ExpectKnownValue(configurationAddress, tfjsonpath.New("settings"), knownvalue.ObjectExact(map[string]knownvalue.Check{
				"regions": knownvalue.TupleExact([]knownvalue.Check{knownvalue.StringExact("US-East"), knownvalue.StringExact("eu-west")}),
				"filters": knownvalue.TupleExact([]knownvalue.Check{knownvalue.ObjectExact(map[string]knownvalue.Check{"name": knownvalue.StringExact("example")})}),
				"domain":  knownvalue.StringExact("Example.COM"),
			})),
		},
		Check: fake.saved("state", `{"regions": ["eu-west", "us-east"], "filters": [{"name": "example", "strict": false}], "domain": "example.com", "limit": 100, "account_id": "123456789012"}`),
	})
}

func TestConfigurationAcceptsANumberAndABooleanAsText(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(resource.TestStep{
		Config: rewritingCode(`settings = { filters = [{ name = "example", strict = "true" }], limit = "5" }`),
		Check:  fake.saved("state", `{"regions": [], "filters": [{"name": "example", "strict": true}], "domain": null, "limit": 5, "account_id": "123456789012"}`),
	})
}

// The server removes the spaces before it checks a name.
func TestConfigurationAcceptsSpacesAroundAName(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(resource.TestStep{
		Config: configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = " alpha " }] }`),
		Check:  fake.saved("state", `{"clusters": [{"name": "alpha"}]}`),
	})
}

// A variable or a function gives a list, a set, or a map, and not a tuple or an object.
func TestConfigurationAcceptsEveryKindOfCollection(t *testing.T) {
	for name, settings := range map[string]string{
		"list":           `{ clusters = tolist([{ name = "alpha" }]) }`,
		"set":            `{ clusters = toset([{ name = "alpha" }]) }`,
		"map":            `tomap({ clusters = [{ name = "alpha" }] })`,
		"map in a tuple": `{ clusters = [tomap({ name = "alpha" })] }`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.run(resource.TestStep{
				Config: configurationCode("kubernetes.self_managed", "settings = "+settings),
				Check:  fake.saved("state", `{"clusters": [{"name": "alpha"}]}`),
			})
		})
	}
}

func TestConfigurationShowsComputedSettings(t *testing.T) {
	newConfigurationFake(t).run(resource.TestStep{
		Config: rewritingCode(""),
		ConfigStateChecks: []statecheck.StateCheck{
			statecheck.ExpectKnownValue(configurationAddress, tfjsonpath.New("computed"), knownvalue.ObjectExact(map[string]knownvalue.Check{"account_id": knownvalue.StringExact("123456789012")})),
		},
	})
}

func TestConfigurationIgnoresASettingThatIsNotInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	code := rewritingCode(`settings = { domain = "example.com" }`)
	fake.run(
		resource.TestStep{Config: code},
		resource.TestStep{PreConfig: func() { fake.change(`{"state": {"limit": 5}}`) }, Config: code, ConfigPlanChecks: noChanges},
	)
}

func TestConfigurationRestoresASettingChangedOutsideTerraform(t *testing.T) {
	for name, outside := range map[string]string{
		"another value": `{"state": {"domain": "other.example"}}`,
		"no value":      `{"state": {"domain": null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			code := rewritingCode(`settings = { domain = "Example.COM" }`)
			fake.run(
				resource.TestStep{Config: code},
				resource.TestStep{
					PreConfig:        func() { fake.change(outside) },
					Config:           code,
					ConfigPlanChecks: anUpdate,
					Check:            fake.saved("state", `{"regions": [], "filters": [], "domain": "example.com", "limit": 100, "account_id": "123456789012"}`),
				},
			)
		})
	}
}

func TestConfigurationResetsASettingThatLeavesTheCode(t *testing.T) {
	for name, test := range map[string]struct{ after, want string }{
		"one setting":  {`settings = { regions = ["eu-west"] }`, `{"regions": ["eu-west"], "filters": [], "domain": null, "limit": 5, "account_id": "123456789012"}`},
		"null":         {`settings = { regions = ["eu-west"], domain = null }`, `{"regions": ["eu-west"], "filters": [], "domain": null, "limit": 5, "account_id": "123456789012"}`},
		"all settings": {``, `{"regions": [], "filters": [], "domain": null, "limit": 5, "account_id": "123456789012"}`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.run(
				resource.TestStep{Config: rewritingCode(`settings = { regions = ["eu-west"], domain = "example.com" }`)},
				resource.TestStep{
					// Terraform never managed the limit, so it stays.
					PreConfig: func() { fake.change(`{"state": {"limit": 5}}`) },
					Config:    rewritingCode(test.after),
					Check:     fake.saved("state", test.want),
				},
			)
		})
	}
}

func TestConfigurationNullInsideASettingMeansNotSet(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(resource.TestStep{
		Config: rewritingCode(`settings = { filters = [{ name = "example", strict = null }] }`),
		Check:  fake.saved("state", `{"regions": [], "filters": [{"name": "example", "strict": false}], "domain": null, "limit": 100, "account_id": "123456789012"}`),
	})
}

// Adding a default to the code changes nothing in Subimage, but from then on
// Terraform manages the setting.
func TestConfigurationManagesADefaultThatIsAddedToTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode(`settings = { domain = "example.com" }`)},
		resource.TestStep{Config: rewritingCode(`settings = { domain = "example.com", limit = 100 }`)},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"state": {"limit": 5}}`) },
			Config:           rewritingCode(`settings = { domain = "example.com", limit = 100 }`),
			ConfigPlanChecks: anUpdate,
		},
	)
}

func TestConfigurationIgnoresADefaultThatLeftTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode(`settings = { domain = "example.com", limit = 100 }`)},
		resource.TestStep{Config: rewritingCode(`settings = { domain = "example.com" }`)},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"state": {"limit": 5}}`) },
			Config:           rewritingCode(`settings = { domain = "example.com" }`),
			ConfigPlanChecks: noChanges,
		},
	)
}

func TestConfigurationEmptiesASlotThatLeavesTheCode(t *testing.T) {
	for name, test := range map[string]struct{ after, want string }{
		"one of two": {`credential_ids = { read = "crd_1" }`, `[{"slot": "read", "credential_id": "crd_1"}]`},
		"all":        {``, `[]`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.credentials["crd_1"], fake.credentials["crd_2"] = true, true
			fake.run(
				resource.TestStep{
					Config: rewritingCode(`credential_ids = { read = "crd_1", write = "crd_2" }`),
					Check:  fake.saved("bindings", `[{"slot": "read", "credential_id": "crd_1"}, {"slot": "write", "credential_id": "crd_2"}]`),
				},
				resource.TestStep{Config: rewritingCode(test.after), Check: fake.saved("bindings", test.want)},
			)
		})
	}
}

func TestConfigurationIgnoresASlotThatIsNotInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"], fake.credentials["crd_2"] = true, true
	code := rewritingCode(`credential_ids = { read = "crd_1" }`)
	fake.run(
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"bindings": [{"slot": "write", "credential_id": "crd_2"}]}`) },
			Config:           code,
			ConfigPlanChecks: noChanges,
		},
	)
}

func TestConfigurationRestoresASlotChangedOutsideTerraform(t *testing.T) {
	for name, outside := range map[string]string{
		"another credential": `{"bindings": [{"slot": "read", "credential_id": "crd_2"}, {"slot": "write", "credential_id": "crd_2"}]}`,
		"no credential":      `{"bindings": [{"slot": "read", "credential_id": null}, {"slot": "write", "credential_id": "crd_2"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.credentials["crd_1"], fake.credentials["crd_2"] = true, true
			code := rewritingCode(`credential_ids = { read = "crd_1" }`)
			fake.run(
				resource.TestStep{Config: code},
				resource.TestStep{
					PreConfig:        func() { fake.change(outside) },
					Config:           code,
					ConfigPlanChecks: anUpdate,
					Check:            fake.saved("bindings", `[{"slot": "read", "credential_id": "crd_1"}, {"slot": "write", "credential_id": "crd_2"}]`),
				},
			)
		})
	}
}

func TestConfigurationExplainsARefusedCredential(t *testing.T) {
	for name, test := range map[string]struct{ code, want string }{
		"unknown slot":       {`credential_ids = { admin = "crd_1" }`, `has no slot\s+admin`},
		"deleted credential": {`credential_ids = { read = "crd_9" }`, `was\s+deleted`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.credentials["crd_1"] = true
			fake.run(resource.TestStep{Config: rewritingCode(test.code), ExpectError: regexp.MustCompile(test.want)})
		})
	}
}

func TestConfigurationIsOnUnlessTheCodeTurnsItOff(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("enabled = false"), Check: fake.saved("enabled", `false`)},
		resource.TestStep{Config: rewritingCode(""), Check: fake.saved("enabled", `true`)},
	)
}

func TestConfigurationTurnsItOnAgainWhenSomebodyTurnsItOff(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:        func() { fake.change(`{"enabled": false}`) },
			Config:           rewritingCode(""),
			ConfigPlanChecks: anUpdate,
			Check:            fake.saved("enabled", `true`),
		},
	)
}

// Subimage doesn't check the settings in a request that has none. A newer version of
// Subimage can refuse a setting that it saved before.
func TestConfigurationTurnsOffAlthoughASettingBecameInvalid(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode(`settings = { domain = "example.com" }`)},
		resource.TestStep{
			PreConfig: func() { fake.only().state["limit"] = -1.0 },
			Config:    rewritingCode("enabled = false\n" + `settings = { domain = "example.com" }`),
			Check:     fake.saved("enabled", `false`),
		},
	)
}

func TestConfigurationStopsWhenSomebodyChangesItAfterThePlan(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	fake.run(
		resource.TestStep{Config: clustersCode(`"alpha": "outpost-alpha", "bravo": "outpost-bravo"`)},
		resource.TestStep{
			Config:           clustersCode(`"alpha": "outpost-alpha"`),
			ConfigPlanChecks: planned(configurationAfterPlan(func() { fake.change(`{"enabled": false}`) })),
			ExpectError:      regexp.MustCompile(`(?s)changed after the plan.*Run\s+terraform\s+plan\s+again`),
		},
		resource.TestStep{
			PreConfig: func() {
				fake.wantSaved("cfg_1", "target_outpost_ids", `{"alpha": "outpost-alpha", "bravo": "outpost-bravo"}`)
			},
			Config: clustersCode(`"alpha": "outpost-alpha"`),
		},
	)
}

func TestConfigurationIsCreatedOnceWhenTheAnswerIsLost(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.loseCreates = 1
	fake.run(resource.TestStep{
		Config: rewritingCode(""),
		Check: fake.check(func() {
			fake.only()
			if fake.createsSent != 2 {
				t.Errorf("the provider sent %d creates, want 2", fake.createsSent)
			}
		}),
	})
}

// The client sends a create again after a lost answer. When the first try still runs
// at the last one, nobody knows yet whether it works.
func TestConfigurationCreateSaysWhenItCanHaveWorked(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.createStillRuns = true
	fake.run(resource.TestStep{
		Config:      rewritingCode(""),
		ExpectError: regexp.MustCompile(`(?s)Look\s+for\s+it\s+in\s+Subimage\s+before\s+you\s+apply\s+again.*import\s+it`),
	}, resource.TestStep{
		PreConfig: func() { fake.only(); fake.deleteAll() },
		Config:    noConfiguration,
	})
}

func TestConfigurationIsCreatedAgainWhenSomebodyDeletesIt(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:        fake.deleteAll,
			Config:           rewritingCode(""),
			ConfigPlanChecks: planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionCreate)),
		},
	)
}

func TestConfigurationDeleteSucceedsWhenItIsAlreadyGone(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{Config: noConfiguration, ConfigPlanChecks: planned(configurationAfterPlan(fake.deleteAll))},
	)
}

func TestConfigurationPlanStopsOnAnotherTenant(t *testing.T) {
	fake, other := newConfigurationFake(t), newConfigurationFake(t)
	other.seed(rewritingType, `{}`)
	fake.run(
		resource.TestStep{PreConfig: fake.use, Config: rewritingCode("")},
		resource.TestStep{PreConfig: other.use, Config: rewritingCode(""), PlanOnly: true, ExpectError: regexp.MustCompile("belongs to another tenant")},
		resource.TestStep{PreConfig: fake.use, Config: rewritingCode(""), ConfigPlanChecks: noChanges},
	)
}

// Both tenants have a configuration with the ID cfg_1.
func TestConfigurationApplyStopsOnAnotherTenant(t *testing.T) {
	for name, code := range map[string]string{
		"update": rewritingCode("enabled = false"),
		"delete": noConfiguration,
	} {
		t.Run(name, func(t *testing.T) {
			fake, other := newConfigurationFake(t), newConfigurationFake(t)
			other.seed(rewritingType, `{}`)
			fake.run(
				resource.TestStep{PreConfig: fake.use, Config: rewritingCode("")},
				resource.TestStep{
					Config:           code,
					ConfigPlanChecks: planned(configurationAfterPlan(other.use)),
					ExpectError:      regexp.MustCompile("belongs to another tenant"),
				},
				resource.TestStep{
					PreConfig:        fake.use,
					Config:           rewritingCode(""),
					ConfigPlanChecks: planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionNoop)),
				},
			)
			other.wantSaved("cfg_1", "revision", `1`)
		})
	}
}

func TestConfigurationPlanStopsOnAnOldVersion(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.old = true
	fake.run(resource.TestStep{Config: rewritingCode(""), PlanOnly: true, ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/configurations,`)})
}

// The routes for configurations are gone, which doesn't mean that this one is.
func TestConfigurationIsKeptWhenTheTenantGetsAnOldVersion(t *testing.T) {
	for name, noRefresh := range map[string]bool{"with a refresh": false, "without a refresh": true} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.noRefresh = noRefresh
			fake.run(
				resource.TestStep{Config: rewritingCode("")},
				resource.TestStep{
					PreConfig:   func() { fake.old = true },
					Config:      noConfiguration,
					ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/configurations,`),
				},
				resource.TestStep{PreConfig: func() { fake.old = false }, Config: rewritingCode(""), ConfigPlanChecks: noChanges},
			)
		})
	}
}

func TestConfigurationDeleteWaitsUntilTheRunEnds(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{PreConfig: func() { fake.runsLeft = 2 }, Config: noConfiguration},
	)
}

// While it's off, no new run can start.
func TestConfigurationDeleteTurnsItOffWhenTheRunDoesNotEnd(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:   func() { fake.runsLeft = -1 },
			Config:      noConfiguration,
			ExpectError: regexp.MustCompile(`(?s)still running.*Apply\s+again\s+when\s+the\s+run\s+ends`),
		},
		resource.TestStep{
			PreConfig: func() { fake.wantSaved("cfg_1", "enabled", `false`); fake.runsLeft = 0 },
			Config:    noConfiguration,
		},
	)
}

// Without a refresh, the second delete has only what the first one saved.
func TestConfigurationDeleteContinuesAfterARunWithoutARefresh(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.noRefresh = true
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:   func() { fake.runsLeft = -1 },
			Config:      rewritingCode(""),
			Destroy:     true,
			ExpectError: regexp.MustCompile(`still running`),
		},
		resource.TestStep{PreConfig: func() { fake.runsLeft = 0 }, Config: rewritingCode(""), Destroy: true},
	)
}

func TestConfigurationDeleteKeepsTheCredentials(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"] = true
	fake.run(
		resource.TestStep{Config: rewritingCode(`credential_ids = { read = "crd_1" }`)},
		resource.TestStep{Config: noConfiguration},
	)
	if !fake.credentials["crd_1"] {
		t.Error("the credential was deleted")
	}
}

// Terraform 1.11 plans a delete from what it knew before the refresh. Planning without
// a refresh does the same on every version.
func TestConfigurationDeleteStartsFromWhatIsInSubimageAtThePlan(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.noRefresh = true
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig: func() { fake.change(`{"state": {"limit": 5}}`); fake.takeWarnings(&fake.planWarnings) },
			Config:    noConfiguration,
			ConfigPlanChecks: planned(configurationAfterPlan(func() {
				if got := fake.takeWarnings(&fake.planWarnings); !strings.Contains(got, "cfg_1 changed") {
					t.Errorf("the plan warns %q, want the change in it", got)
				}
			})),
		},
	)
}

func TestConfigurationDeleteStopsWhenSomebodyChangesItAfterThePlan(t *testing.T) {
	for name, test := range map[string]struct{ code, enabled string }{
		"on":  {"", `true`},
		"off": {"enabled = false", `false`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.run(
				resource.TestStep{Config: rewritingCode(test.code)},
				resource.TestStep{
					Config:           noConfiguration,
					ConfigPlanChecks: planned(configurationAfterPlan(func() { fake.change(`{"state": {"limit": 5}}`) })),
					ExpectError:      regexp.MustCompile(`(?s)changed after the plan.*wasn't\s+deleted.*Run\s+terraform\s+plan\s+again`),
				},
				resource.TestStep{
					PreConfig: func() { fake.wantSaved("cfg_1", "enabled", test.enabled) },
					Config:    noConfiguration,
				},
			)
		})
	}
}

func TestConfigurationDeleteStopsWhenSomebodyChangesItDuringARun(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig: func() {
				fake.runsLeft = 1
				fake.afterDelete = func() { fake.configurations["cfg_1"].revision++ }
			},
			Config:      noConfiguration,
			ExpectError: regexp.MustCompile(`(?s)changed after the plan.*wasn't\s+deleted`),
		},
		resource.TestStep{PreConfig: func() { fake.only() }, Config: noConfiguration},
	)
}

func TestConfigurationRefusesBadCodeAtPlanTime(t *testing.T) {
	newConfigurationFake(t)
	for name, test := range map[string]struct{ code, want string }{
		"a type that isn't turned on": {configurationCode("example.other", ""), `It\s+supports:\s+aws.accounts,\s+example.rewriting,\s+kubernetes.self_managed`},
		"an unknown setting":          {configurationCode("kubernetes.self_managed", `settings = { cluster = [] }`), `no setting named cluster.\s+Its\s+settings\s+are:\s+clusters`},
		"an unknown nested value":     {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha", region = "x" }] }`), `clusters\[0\]\s+has\s+no\s+value\s+named\s+region`},
		"a missing value":             {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }, {}] }`), `clusters\[1\]\s+needs\s+a\s+value\s+for\s+name`},
		"a bad name":                  {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "a b" }] }`), `clusters\[0\].name\s+must\s+match`},
		"text that is too short":      {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "" }] }`), `clusters\[0\].name.*at\s+least\s+1\s+character`},
		"text that is too long":       {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "`+strings.Repeat("a", 254)+`" }] }`), `clusters\[0\].name.*at\s+most\s+253\s+characters`},
		"text instead of a list":      {configurationCode("kubernetes.self_managed", `settings = { clusters = "alpha" }`), `clusters\s+must\s+be\s+a\s+list`},
		"text instead of an object":   {configurationCode("kubernetes.self_managed", `settings = { clusters = ["alpha"] }`), `clusters\[0\]\s+must\s+be\s+an\s+object`},
		"a number instead of text":    {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = 1 }] }`), `clusters\[0\].name\s+must\s+be\s+a\s+string`},
		"text instead of a number":    {rewritingCode(`settings = { limit = "many" }`), `limit\s+must\s+be\s+a\s+number`},
		"a number instead of true":    {rewritingCode(`settings = { filters = [{ name = "example", strict = 1 }] }`), `filters\[0\].strict\s+must\s+be\s+true\s+or\s+false`},
		"a computed setting":          {rewritingCode(`settings = { account_id = "123456789012" }`), `Subimage\s+sets\s+account_id\s+itself`},
		"settings that are a list":    {rewritingCode(`settings = ["alpha"]`), `settings\s+must\s+be\s+an\s+object`},
		"an account ID as a number":   {configurationCode("aws.accounts", `settings = { account_ids = [123456789012] }`), `account_ids\[0\]\s+must\s+be\s+a\s+string`},
		"outposts of AWS accounts":    {configurationCode("aws.accounts", `target_outpost_ids = {}`), `Remove\s+target_outpost_ids`},
		"an empty ID":                 {rewritingCode(`credential_ids = { read = "" }`), `credential_ids\s+has\s+no\s+ID\s+for\s+read`},
	} {
		t.Run(name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: configurationProviders,
				Steps:                    []resource.TestStep{{Config: test.code, PlanOnly: true, ExpectError: regexp.MustCompile(test.want)}},
			})
		})
	}
}

// The name is unknown until the apply makes the other resource.
func TestConfigurationChecksASettingWhenItsValueIsKnown(t *testing.T) {
	newConfigurationFake(t).run(resource.TestStep{
		Config: `resource "terraform_data" "cluster" { input = "a b" }` + "\n" +
			configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = terraform_data.cluster.output }] }`),
		ExpectError: regexp.MustCompile(`clusters\[0\].name\s+must\s+match`),
	})
}

func TestConfigurationUsesAnOutpostThatTheSameApplyMakes(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	fake.run(resource.TestStep{
		Config: `resource "terraform_data" "outpost" { input = { name = "alpha", id = "outpost-alpha" } }` + "\n" +
			configurationCode("kubernetes.self_managed", `
  settings           = { clusters = [{ name = terraform_data.outpost.output.name }] }
  target_outpost_ids = { alpha = terraform_data.outpost.output.id }`),
		Check: fake.saved("target_outpost_ids", `{"alpha": "outpost-alpha"}`),
	})
}

func TestConfigurationExplainsARefusedOutpost(t *testing.T) {
	for name, test := range map[string]struct{ outposts, want string }{
		"of a cluster that isn't in settings": {`{ bravo = "outpost-bravo" }`, `must\s+also\s+be\s+in\s+settings`},
		"that reaches another cluster":        {`{ alpha = "outpost-bravo" }`, `must\s+be\s+the\s+name\s+of\s+the\s+cluster`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.addOutposts("alpha", "bravo")
			fake.run(resource.TestStep{
				Config:      configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`+"\ntarget_outpost_ids = "+test.outposts),
				ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

// seed makes the configuration cfg_1, which Terraform doesn't know.
func (f *configurationFake) seed(typeID, body string) {
	f.t.Helper()
	f.configurations["cfg_1"] = &fakeConfiguration{
		id: "cfg_1", typeID: typeID, enabled: true,
		state: map[string]any{}, bindings: map[string]string{}, outposts: map[string]string{},
	}
	f.made++
	f.change(body)
}

func importStep(code string) resource.TestStep {
	return resource.TestStep{Config: code, ResourceName: configurationAddress, ImportState: true, ImportStateId: "cfg_1", ImportStatePersist: true}
}

func TestConfigurationImportShowsNoChangesForTheSameCode(t *testing.T) {
	for name, test := range map[string]struct{ typeID, saved, code string }{
		"clusters in another order": {
			"kubernetes.self_managed",
			`{"state": {"clusters": [{"name": "bravo"}, {"name": "alpha"}]}, "target_outpost_ids": {"alpha": "outpost-alpha", "bravo": "outpost-bravo"}}`,
			`settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }
			target_outpost_ids = { alpha = "outpost-alpha", bravo = "outpost-bravo" }`,
		},
		"a default that the code leaves out": {rewritingType, `{"state": {"filters": [{"name": "example"}]}}`, `settings = { filters = [{ name = "example" }] }`},
		"a default that the code has":        {rewritingType, `{"state": {"domain": "example.com"}}`, `settings = { domain = "example.com", limit = 100 }`},
		"AWS accounts and regions in another order": {
			"aws.accounts",
			`{"state": {"account_ids": ["222222222222", "111111111111"], "regions": ["us-east-1", "eu-west-1"], "regions_enforced_by_scp": true}, "bindings": [{"slot": "read", "credential_id": "crd_1"}]}`,
			`settings = { account_ids = ["111111111111", "222222222222"], regions = ["eu-west-1", "us-east-1"], regions_enforced_by_scp = true }
			credential_ids = { read = "crd_1" }`,
		},
		"a decimal number":       {rewritingType, `{"state": {"limit": 0.1}}`, `settings = { limit = 0.1 }`},
		"off, with a credential": {rewritingType, `{"enabled": false, "bindings": [{"slot": "read", "credential_id": "crd_1"}]}`, "enabled = false\n" + `credential_ids = { read = "crd_1" }`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.addOutposts("alpha", "bravo")
			fake.credentials["crd_1"] = true
			fake.seed(test.typeID, test.saved)
			code := configurationCode(test.typeID, test.code)
			fake.run(importStep(code), resource.TestStep{Config: code, ConfigPlanChecks: noChanges})
		})
	}
}

func TestConfigurationImportShowsASettingThatDiffers(t *testing.T) {
	for name, code := range map[string]string{
		"another value":                `settings = { regions = ["eu-west"], domain = "other.example" }`,
		"another value than a default": `settings = { regions = ["eu-west"], domain = "example.com", limit = 5 }`,
		"a setting not in the code":    `settings = { regions = ["eu-west"] }`,
		"no settings in the code":      ``,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.seed(rewritingType, `{"state": {"regions": ["eu-west"], "domain": "example.com"}}`)
			fake.run(importStep(rewritingCode(code)), resource.TestStep{Config: rewritingCode(code), ConfigPlanChecks: anUpdate})
		})
	}
}

func TestConfigurationImportThenApplyResetsASettingThatIsNotInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.seed(rewritingType, `{"state": {"regions": ["eu-west"], "domain": "example.com"}}`)
	code := rewritingCode(`settings = { regions = ["eu-west"] }`)
	fake.run(importStep(code), resource.TestStep{
		Config: code,
		Check:  fake.saved("state", `{"regions": ["eu-west"], "filters": [], "domain": null, "limit": 100, "account_id": "123456789012"}`),
	})
}

// The plan has to show the outposts that the apply clears.
func TestConfigurationImportShowsOutpostsThatTheCodeLeavesOut(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	fake.seed("kubernetes.self_managed", `{"state": {"clusters": [{"name": "alpha"}]}, "target_outpost_ids": {"alpha": "outpost-alpha"}}`)
	code := configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`)
	fake.run(importStep(code), resource.TestStep{
		Config:           code,
		ConfigPlanChecks: planned(onlyClusterChanges("alpha")),
		Check:            fake.saved("target_outpost_ids", `{}`),
	})
}

// An import takes every setting into the state. The first update after it ends that.
func TestConfigurationIgnoresOtherSettingsAfterAnImportAndAnUpdate(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.seed(rewritingType, `{"enabled": false, "state": {"regions": ["eu-west"]}}`)
	code := rewritingCode(`settings = { regions = ["eu-west"] }`)
	fake.run(
		importStep(code),
		resource.TestStep{Config: code, ConfigPlanChecks: anUpdate},
		resource.TestStep{PreConfig: func() { fake.change(`{"state": {"domain": "example.com"}}`) }, Config: code, ConfigPlanChecks: noChanges},
	)
}

func TestConfigurationManagesADefaultAfterAnImportAndAnUpdate(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.seed(rewritingType, `{"enabled": false, "state": {"regions": ["eu-west"]}}`)
	code := rewritingCode(`settings = { regions = ["eu-west"], limit = 100 }`)
	fake.run(
		importStep(code),
		resource.TestStep{Config: code, ConfigPlanChecks: anUpdate},
		resource.TestStep{PreConfig: func() { fake.change(`{"state": {"limit": 5}}`) }, Config: code, ConfigPlanChecks: anUpdate},
	)
}

func TestConfigurationImportNeedsAnExistingID(t *testing.T) {
	newConfigurationFake(t).run(resource.TestStep{
		Config: rewritingCode(""), ResourceName: configurationAddress, ImportState: true, ImportStateId: "cfg_9",
		ExpectError: regexp.MustCompile("Cannot import non-existent remote object"),
	})
}

// A cluster moves in two applies, and is in one of the configurations all the time.
func TestConfigurationMovesAClusterInTwoApplies(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo", "charlie")
	// The older configuration keeps a cluster that both have, so the order matters.
	code := func(old, new string) string {
		return fmt.Sprintf(`
resource "subimage_configuration" "old" {
  type               = "kubernetes.self_managed"
  settings           = { clusters = [for name in %[1]s : { name = name }] }
  target_outpost_ids = { for name in %[1]s : name => "outpost-${name}" }
}

resource "subimage_configuration" "new" {
  type               = "kubernetes.self_managed"
  settings           = { clusters = [for name in %[2]s : { name = name }] }
  target_outpost_ids = { for name in %[2]s : name => "outpost-${name}" }
  depends_on         = [subimage_configuration.old]
}
`, old, new)
	}
	fake.run(
		resource.TestStep{Config: code(`["alpha", "bravo"]`, `["charlie"]`)},
		resource.TestStep{
			PreConfig: func() { fake.takeWarnings(&fake.applyWarnings) },
			Config:    code(`["alpha", "bravo"]`, `["bravo", "charlie"]`),
			Check: fake.check(func() {
				if got := fake.takeWarnings(&fake.applyWarnings); !strings.Contains(got, "- bravo is read by cfg_1.") {
					t.Errorf("the warnings are %q", got)
				}
				fake.wantSaved("cfg_1", "state", `{"clusters": [{"name": "alpha"}, {"name": "bravo"}]}`)
				fake.wantSaved("cfg_2", "state", `{"clusters": [{"name": "bravo"}, {"name": "charlie"}]}`)
			}),
		},
		resource.TestStep{
			Config: code(`["alpha"]`, `["bravo", "charlie"]`),
			Check: fake.check(func() {
				fake.wantSaved("cfg_1", "state", `{"clusters": [{"name": "alpha"}]}`)
				fake.wantSaved("cfg_2", "state", `{"clusters": [{"name": "bravo"}, {"name": "charlie"}]}`)
			}),
		},
	)
}

func TestConfigurationWarnsWhenItIsNotReady(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(resource.TestStep{
		Config: configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`),
		Check: fake.check(func() {
			if got := fake.takeWarnings(&fake.applyWarnings); !strings.Contains(got, "- alpha has no outpost. Choose the outpost that reaches alpha.") {
				t.Errorf("the warnings are %q", got)
			}
		}),
	})
}

func TestConfigurationDoesNotWarnWhenItIsReady(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	fake.run(resource.TestStep{
		Config: clustersCode(`"alpha": "outpost-alpha"`),
		Check: fake.check(func() {
			if got := fake.takeWarnings(&fake.applyWarnings); got != "" {
				t.Errorf("the warnings are %q", got)
			}
		}),
	})
}

// warningsOfThePlan applies the code before, makes a change outside Terraform, and
// returns what the plan for the code after warns about.
func warningsOfThePlan(t *testing.T, typeID, before, outside, after string) string {
	t.Helper()
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	fake.credentials["crd_1"], fake.credentials["crd_2"] = true, true
	warnings := ""
	fake.run(
		resource.TestStep{Config: configurationCode(typeID, before)},
		resource.TestStep{
			PreConfig:        func() { fake.change(outside); fake.takeWarnings(&fake.planWarnings) },
			Config:           configurationCode(typeID, after),
			ConfigPlanChecks: planned(configurationAfterPlan(func() { warnings = fake.takeWarnings(&fake.planWarnings) })),
		},
	)
	return warnings
}

// Terraform ignores what isn't in the code. When the code starts to manage it, the
// plan shows an addition, although the apply replaces what somebody else put there.
func TestConfigurationPlanWarnsBeforeItReplacesAValue(t *testing.T) {
	const cluster, rewriting = "kubernetes.self_managed", rewritingType
	for name, test := range map[string]struct{ typeID, before, outside, after, want string }{
		"an AWS account": {"aws.accounts", ``, `{"state": {"account_ids": ["111111111111", "222222222222"]}}`,
			`settings = { account_ids = ["222222222222"] }`, "- settings.account_ids loses 111111111111\n\nSubimage stops reading an account"},
		"a limit on the AWS regions": {"aws.accounts", ``, `{"state": {"regions": ["us-east-1"], "regions_enforced_by_scp": true}}`,
			`settings = { regions = [] }`, "- settings.regions\n"},
		"a cluster": {cluster, ``, `{"state": {"clusters": [{"name": "alpha"}]}}`,
			`settings = { clusters = [{ name = "bravo" }] }`, "- settings.clusters loses alpha\n"},
		"one of two clusters": {cluster, ``, `{"state": {"clusters": [{"name": "alpha"}, {"name": "charlie"}]}}`,
			`settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }`, "- settings.clusters loses charlie\n"},
		"a cluster and its outpost": {cluster, ``, `{"state": {"clusters": [{"name": "alpha"}]}, "target_outpost_ids": {"alpha": "outpost-alpha"}}`,
			"settings = { clusters = [{ name = \"bravo\" }] }\ntarget_outpost_ids = { bravo = \"outpost-bravo\" }", "- settings.clusters loses alpha\n- target_outpost_ids loses the outpost of alpha\n"},
		"an outpost": {cluster, `settings = { clusters = [{ name = "alpha" }] }`, `{"target_outpost_ids": {"alpha": "outpost-alpha"}}`,
			"settings = { clusters = [{ name = \"alpha\" }] }\ntarget_outpost_ids = {}", "- target_outpost_ids loses the outpost of alpha\n"},
		"a setting": {rewriting, ``, `{"state": {"domain": "example.com"}}`,
			`settings = { domain = "other.example" }`, "- settings.domain\n"},
		"a setting that gets its default": {rewriting, ``, `{"state": {"limit": 5}}`,
			`settings = { limit = 100 }`, "- settings.limit\n"},
		"a credential": {rewriting, ``, `{"bindings": [{"slot": "read", "credential_id": "crd_1"}]}`,
			`credential_ids = { read = "crd_2" }`, "- credential_ids.read loses crd_1\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := warningsOfThePlan(t, test.typeID, test.before, test.outside, test.after); !strings.Contains(got, test.want) {
				t.Errorf("the plan warns %q, want %q in it", got, test.want)
			}
		})
	}
}

func TestConfigurationPlanDoesNotWarnWhenItReplacesNothing(t *testing.T) {
	const cluster, rewriting = "kubernetes.self_managed", rewritingType
	for name, test := range map[string]struct{ typeID, before, outside, after string }{
		"the same cluster and outpost": {cluster, ``, `{"state": {"clusters": [{"name": "alpha"}]}, "target_outpost_ids": {"alpha": "outpost-alpha"}}`,
			"settings = { clusters = [{ name = \"alpha\" }] }\ntarget_outpost_ids = { alpha = \"outpost-alpha\" }"},
		"a new cluster": {cluster, ``, `{}`,
			"settings = { clusters = [{ name = \"bravo\" }] }\ntarget_outpost_ids = { bravo = \"outpost-bravo\" }"},
		"another setting":              {rewriting, ``, `{"state": {"domain": "example.com"}}`, `settings = { limit = 7 }`},
		"a setting that was in code":   {rewriting, `settings = { domain = "a.example" }`, `{"state": {"domain": "example.com"}}`, `settings = { domain = "b.example" }`},
		"the same credential":          {rewriting, ``, `{"bindings": [{"slot": "read", "credential_id": "crd_1"}]}`, `credential_ids = { read = "crd_1" }`},
		"a credential in another slot": {rewriting, ``, `{"bindings": [{"slot": "read", "credential_id": "crd_1"}]}`, `credential_ids = { write = "crd_2" }`},
		"a slot that was in code":      {rewriting, `credential_ids = { read = "crd_2" }`, `{"bindings": [{"slot": "read", "credential_id": "crd_1"}]}`, `credential_ids = { read = "crd_2", write = "crd_2" }`},
	} {
		t.Run(name, func(t *testing.T) {
			if got := warningsOfThePlan(t, test.typeID, test.before, test.outside, test.after); got != "" {
				t.Errorf("the plan warns %q", got)
			}
		})
	}
}

func TestConfigurationPlanWarnsThatARunDeletesTheDataOfALostCluster(t *testing.T) {
	got := warningsOfThePlan(t, "kubernetes.self_managed", ``, `{"state": {"clusters": [{"name": "alpha"}]}}`, `settings = { clusters = [{ name = "bravo" }] }`)

	if !strings.Contains(got, "The next run deletes its data") {
		t.Errorf("the plan warns %q", got)
	}
}

func TestConfigurationPlanWarnsWhenItDoesNotKnowTheNewValuesYet(t *testing.T) {
	for name, settings := range map[string]string{
		"one value":    `settings = { clusters = [{ name = terraform_data.new.output }] }`,
		"all settings": `settings = terraform_data.new.output == "" ? null : { clusters = [{ name = terraform_data.new.output }] }`,
	} {
		t.Run(name, func(t *testing.T) {
			got := warningsOfThePlan(t, "kubernetes.self_managed", ``, `{"state": {"clusters": [{"name": "alpha"}]}}`,
				settings+"\n}\n"+`resource "terraform_data" "new" {`+"\n"+`input = "bravo"`)

			if !strings.Contains(got, "- settings.clusters loses alpha\n") || !strings.Contains(got, "doesn't know all of the new values yet") {
				t.Errorf("the plan warns %q", got)
			}
		})
	}
}

func TestConfigurationReadsAWSAccounts(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"] = true
	code := func(settings string) string {
		return configurationCode("aws.accounts", "settings = "+settings+"\ncredential_ids = { read = \"crd_1\" }")
	}
	fake.run(
		resource.TestStep{
			Config: code(`{ account_ids = ["111111111111", "222222222222"] }`),
			Check: resource.ComposeTestCheckFunc(
				fake.saved("bindings", `[{"slot": "read", "credential_id": "crd_1"}]`),
				fake.savedSettings(`{"account_ids": ["111111111111", "222222222222"]}`),
				fake.check(func() {
					if got := fake.takeWarnings(&fake.applyWarnings); got != "" {
						t.Errorf("the warnings are %q", got)
					}
				}),
			),
		},
		resource.TestStep{Config: code(`{ account_ids = toset(["222222222222", "111111111111"]) }`), ConfigPlanChecks: noChanges},
		// Subimage refuses the two together, so one request has to change both.
		resource.TestStep{
			Config: code(`{ scan_all_active_organization_accounts = true }`),
			Check:  fake.savedSettings(`{"account_ids": [], "scan_all_active_organization_accounts": true}`),
		},
	)
}

// The example examples/aws-account does this too, after it creates the role.
func TestConfigurationWaitsForANewAWSCredential(t *testing.T) {
	tenant := newWholeTenant(t)
	tenant.credentials.refusals = 2
	code := func(accounts string) string {
		return credentialVerificationCode(`
  type     = "aws.scan_role"
  settings = { account_ids = `+accounts+` }`, `timeout = "15s"`) +
			configurationCode("aws.accounts", `
  settings       = { account_ids = `+accounts+` }
  credential_ids = { read = subimage_credential_verification.test.credential_id }`)
	}
	credentialUnitTest(t, tenant.credentials,
		resource.TestStep{
			Config: code(`["111111111111"]`),
			Check: tenant.configurations.check(func() {
				if last := tenant.changes[len(tenant.changes)-1]; last != "POST /api/configurations" {
					t.Errorf("the last change is %s, want the configuration", last)
				}
				if !tenant.credentials.credentials["cred_1"].verified {
					t.Error("the credential doesn't work yet")
				}
				tenant.configurations.wantSaved("cfg_1", "readiness", `{"status": "ready", "reasons": [], "warnings": []}`)
			}),
		},
		resource.TestStep{
			PreConfig: func() { tenant.changes = nil },
			Config:    code(`["111111111111", "222222222222"]`),
			Check: tenant.configurations.check(func() {
				want := []string{"PATCH /api/credentials/cred_1", "POST /api/credentials/cred_1/verify", "PATCH /api/configurations/cfg_1"}
				if got := slices.Compact(tenant.changes); !slices.Equal(got, want) {
					t.Errorf("the changes are %q, want %q", got, want)
				}
			}),
		},
	)
}

// Subimage saves an empty list of regions as null, and then drops the confirmation.
func TestConfigurationAcceptsNoAWSRegions(t *testing.T) {
	fake := newConfigurationFake(t)
	code := func(regions string) string {
		return configurationCode("aws.accounts", `settings = { account_ids = ["111111111111"], regions_enforced_by_scp = true, regions = `+regions+` }`)
	}
	fake.run(
		resource.TestStep{Config: code(`[]`), Check: fake.savedSettings(`{"regions": null, "regions_enforced_by_scp": false}`)},
		resource.TestStep{Config: code(`["us-east-1"]`), Check: fake.savedSettings(`{"regions": ["us-east-1"], "regions_enforced_by_scp": true}`)},
		resource.TestStep{Config: code(`null`), Check: fake.savedSettings(`{"regions": null, "regions_enforced_by_scp": false}`)},
	)
}

func TestConfigurationShowsWhySubimageRefusesAWSSettings(t *testing.T) {
	for name, test := range map[string]struct{ settings, want string }{
		"regions without a confirmation":  {`{ regions = ["us-east-1"] }`, `Confirm\s+only\s+when\s+a\s+service\s+control\s+policy`},
		"accounts and their organization": {`{ account_ids = ["111111111111"], scan_all_active_organization_accounts = true }`, `account_ids\s+must\s+be\s+empty`},
		"an account ID that is too short": {`{ account_ids = ["1111"] }`, `must\s+be\s+exactly\s+12\s+digits`},
	} {
		t.Run(name, func(t *testing.T) {
			newConfigurationFake(t).run(resource.TestStep{
				Config:      configurationCode("aws.accounts", "settings = "+test.settings),
				ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

// Subimage saves a resource that it doesn't know, and a run then skips it.
func TestConfigurationPlanWarnsAboutAValueThatSubimageDoesNotKnow(t *testing.T) {
	for name, test := range map[string]struct{ functions, want string }{
		"a typo":          {`["iam", "ec2:instnace"]`, "- \"ec2:instnace\" in settings.resource_functions"},
		"known resources": {`["iam", "ec2:instance"]`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := warningsOfThePlan(t, "aws.accounts", ``, `{}`, `settings = { resource_functions = `+test.functions+` }`)

			if test.want == "" && got != "" || !strings.Contains(got, test.want) {
				t.Errorf("the plan warns %q, want %q in it", got, test.want)
			}
		})
	}
}

// Somebody chooses the outposts of private EKS clusters in Subimage. Terraform must
// neither show them nor remove them.
func TestConfigurationKeepsTheOutpostsOfEKSClusters(t *testing.T) {
	const cluster = "arn:aws:eks:us-east-1:111111111111:cluster/example"
	fake := newConfigurationFake(t)
	fake.seed("aws.accounts", `{"state": {"account_ids": ["111111111111"]}}`)
	fake.only().outposts[cluster] = "outpost-example"
	code := func(accounts string) string {
		return configurationCode("aws.accounts", "settings = { account_ids = "+accounts+" }")
	}
	fake.run(
		importStep(code(`["111111111111"]`)),
		resource.TestStep{Config: code(`["111111111111"]`), ConfigPlanChecks: noChanges},
		resource.TestStep{
			Config: code(`["111111111111", "222222222222"]`),
			Check:  fake.saved("target_outpost_ids", `{"`+cluster+`": "outpost-example"}`),
		},
	)
}

func TestConfigurationWarnsWhenAnotherOneReadsTheSameAWSAccount(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"] = true
	fake.run(resource.TestStep{
		Config: `
resource "subimage_configuration" "old" {
  type           = "aws.accounts"
  settings       = { account_ids = ["111111111111"] }
  credential_ids = { read = "crd_1" }
}

resource "subimage_configuration" "new" {
  type           = "aws.accounts"
  settings       = { account_ids = ["111111111111"] }
  credential_ids = { read = "crd_1" }
  depends_on     = [subimage_configuration.old]
}
`,
		Check: fake.check(func() {
			got := fake.takeWarnings(&fake.applyWarnings)
			// Only the data of a cluster goes when no configuration reads it.
			if !strings.Contains(got, "- 111111111111 is read by cfg_1.") || strings.Contains(got, "delete") {
				t.Errorf("the warnings are %q", got)
			}
		}),
	})
}

// This runs against a real tenant, only with TF_ACC=1. The configuration is off,
// and its cluster has no outpost, so nothing runs.
func TestAccConfiguration(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC isn't set")
	}
	name := "tf-acc-" + acctest.RandString(8)
	code := func(clusters string) string {
		return configurationCode("kubernetes.self_managed", "enabled = false\nsettings = { clusters = ["+clusters+"] }")
	}
	one, two := fmt.Sprintf("{ name = %q }", name+"-1"), fmt.Sprintf("{ name = %q }", name+"-2")
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: configurationProviders,
		Steps: []resource.TestStep{
			{Config: code(one)},
			{Config: code(one + ", " + two), ConfigPlanChecks: anUpdate},
			{Config: code(two + ", " + one), ConfigPlanChecks: noChanges},
			{Config: code(one + ", " + two), ResourceName: configurationAddress, ImportState: true, ImportStateVerify: true},
			{Config: code(one), ConfigPlanChecks: anUpdate},
		},
	})
}
