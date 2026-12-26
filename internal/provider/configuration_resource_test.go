package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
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

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const configurationAddress = "subimage_configuration.test"

var configurationProviders = map[string]func() (tfprotov6.ProviderServer, error){
	"subimage": providerserver.NewProtocol6WithError(New("test")()),
}

// run applies the steps with real Terraform, then destroys what is left.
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

func configurationCode(typeID, arguments string) string {
	return fmt.Sprintf("resource \"subimage_configuration\" \"test\" {\n  type = %q\n%s\n}\n", typeID, arguments)
}

func rewritingCode(arguments string) string { return configurationCode(rewritingType, arguments) }

// clustersCode lists the clusters, each with its outpost.
func clustersCode(outposts map[string]string) string {
	var clusters, ids strings.Builder
	for _, cluster := range slices.Sorted(maps.Keys(outposts)) {
		fmt.Fprintf(&clusters, "    { name = %q },\n", cluster)
		fmt.Fprintf(&ids, "    %q = %q\n", cluster, outposts[cluster])
	}
	return configurationCode("kubernetes.self_managed",
		fmt.Sprintf("  settings = { clusters = [\n%s  ] }\n  target_outpost_ids = {\n%s  }", &clusters, &ids))
}

func (f *configurationFake) addOutposts(clusters ...string) map[string]string {
	ids := map[string]string{}
	for _, cluster := range clusters {
		ids[cluster] = "outpost-" + cluster
		f.outposts[ids[cluster]] = cluster
	}
	return ids
}

func planned(actions ...plancheck.PlanCheck) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: actions}
}

// afterPlan runs between the plan and the apply. The refresh at the start of a
// plan would find the change first.
type afterPlan func()

func (change afterPlan) CheckPlan(context.Context, plancheck.CheckPlanRequest, *plancheck.CheckPlanResponse) {
	change()
}

// noConfiguration has no configuration in it, so Terraform deletes the one in the state.
const noConfiguration = `resource "terraform_data" "other" {}`

var (
	noChanges = planned(plancheck.ExpectEmptyPlan())
	anUpdate  = planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionUpdate))
)

func with(outposts map[string]string, cluster, id string) map[string]string {
	changed := maps.Clone(outposts)
	changed[cluster] = id
	return changed
}

func TestConfigurationChangesOneClusterOfEight(t *testing.T) {
	fake := newConfigurationFake(t)
	others := fake.addOutposts("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf")
	fake.addOutposts("hotel")
	fake.outposts["outpost-hotel-2"] = "hotel"
	configurationID := ""

	// Each step sends one request, and leaves the other seven as they were.
	step := func(outposts map[string]string, method string) resource.TestStep {
		return resource.TestStep{
			Config: clustersCode(outposts),
			Check: fake.check(func() {
				writes := fake.takeWrites()
				if len(writes) != 1 || writes[0].method != method {
					t.Fatalf("the provider sent %+v, want one %s", writes, method)
				}
				current := fake.only()
				if configurationID == "" {
					configurationID = current.id
				}
				if current.id != configurationID {
					t.Errorf("Terraform replaced the configuration")
				}
				if !maps.Equal(current.outposts, outposts) {
					t.Errorf("the outposts are %v, want %v", current.outposts, outposts)
				}
				if names := clusterNames(current.state); !slices.Equal(names, slices.Sorted(maps.Keys(outposts))) {
					t.Errorf("the clusters are %v", names)
				}
			}),
		}
	}
	added := step(with(others, "hotel", "outpost-hotel"), http.MethodPatch)
	added.ConfigPlanChecks = planned(onlyClusterChanges("hotel"))
	changed := step(with(others, "hotel", "outpost-hotel-2"), http.MethodPatch)
	changed.ConfigPlanChecks = planned(onlyClusterChanges("hotel"))
	removed := step(others, http.MethodPatch)
	removed.ConfigPlanChecks = planned(onlyClusterChanges("hotel"))
	fake.run(step(others, http.MethodPost), added, changed, removed)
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

func TestConfigurationSendsClustersAndOutpostsTogether(t *testing.T) {
	fake := newConfigurationFake(t)
	outposts := fake.addOutposts("alpha", "bravo")
	clusters := func(names ...string) map[string]any {
		list := []any{}
		for _, name := range names {
			list = append(list, map[string]any{"name": name})
		}
		return map[string]any{"clusters": list}
	}
	one := `settings = { clusters = [{ name = "alpha" }] }`
	fake.run(
		resource.TestStep{
			Config: clustersCode(outposts),
			Check: fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPost, path: "/api/configurations", body: map[string]any{
					"type_id": "kubernetes.self_managed", "enabled": true, "state": clusters("alpha", "bravo"),
					"target_outpost_ids": map[string]any{"alpha": "outpost-alpha", "bravo": "outpost-bravo"},
				}})
			}),
		},
		resource.TestStep{
			Config: clustersCode(map[string]string{"alpha": "outpost-alpha"}),
			Check: fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{
					"expected_revision": 1.0, "state": clusters("alpha"),
					"target_outpost_ids": map[string]any{"alpha": "outpost-alpha"},
				}})
			}),
		},
		// The outposts leave the code, so Terraform clears them.
		resource.TestStep{
			Config: configurationCode("kubernetes.self_managed", one),
			Check: fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{
					"expected_revision": 2.0, "state": clusters("alpha"), "target_outpost_ids": nil,
				}})
			}),
		},
		// From now on, Terraform ignores them.
		resource.TestStep{
			PreConfig:        func() { fake.change(map[string]any{"target_outpost_ids": map[string]any{"alpha": "outpost-alpha"}}) },
			Config:           configurationCode("kubernetes.self_managed", one),
			ConfigPlanChecks: noChanges,
		},
	)
}

func TestConfigurationShowsAnOutpostChangedOutsideTerraform(t *testing.T) {
	fake := newConfigurationFake(t)
	outposts := fake.addOutposts("alpha", "bravo")
	fake.run(
		resource.TestStep{Config: clustersCode(outposts)},
		resource.TestStep{
			PreConfig: func() {
				fake.change(map[string]any{"target_outpost_ids": map[string]any{"alpha": "outpost-alpha"}})
			},
			Config:           clustersCode(outposts),
			ConfigPlanChecks: anUpdate,
			Check: fake.check(func() {
				if current := fake.only(); !maps.Equal(current.outposts, outposts) {
					t.Errorf("the outposts are %v", current.outposts)
				}
			}),
		},
	)
}

func TestConfigurationIgnoresTheOrderOfClusters(t *testing.T) {
	fake := newConfigurationFake(t)
	code := func(names string) string {
		return configurationCode("kubernetes.self_managed", "settings = { clusters = [for name in "+names+" : { name = name }] }")
	}
	fake.run(
		resource.TestStep{Config: code(`["alpha", "bravo", " charlie "]`)},
		resource.TestStep{Config: code(`["charlie", "alpha", "bravo"]`), ConfigPlanChecks: anUpdate},
		resource.TestStep{Config: code(`["bravo", "charlie", "alpha"]`), ConfigPlanChecks: noChanges},
		resource.TestStep{
			PreConfig: func() {
				fake.change(map[string]any{"state": map[string]any{"clusters": []any{
					map[string]any{"name": "alpha"}, map[string]any{"name": "charlie"}, map[string]any{"name": "bravo"},
				}}})
			},
			Config:           code(`["bravo", "charlie", "alpha"]`),
			ConfigPlanChecks: noChanges,
		},
	)
}

const rewrittenSettings = `
  settings = {
    regions = ["US-East", "eu-west"]
    filters = [{ name = "Example" }]
    domain  = "Example.COM"
  }`

// The test framework plans again after each step, and fails when that plan isn't
// empty. So this also covers the values that the server rewrites.
func TestConfigurationManagesOnlyTheSettingsInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	domainIs := func(want any) resource.TestCheckFunc {
		return fake.check(func() {
			if current := fake.only(); current.state["domain"] != want || current.state["limit"] != 5.0 {
				t.Errorf("the settings are %v", current.state)
			}
		})
	}
	fake.run(
		resource.TestStep{
			Config: rewritingCode(rewrittenSettings),
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue(configurationAddress, tfjsonpath.New("settings").AtMapKey("domain"), knownvalue.StringExact("Example.COM")),
				statecheck.ExpectKnownValue(configurationAddress, tfjsonpath.New("computed"), knownvalue.ObjectExact(map[string]knownvalue.Check{"account_id": knownvalue.StringExact("123456789012")})),
				statecheck.ExpectKnownValue(configurationAddress, tfjsonpath.New("tenant"), knownvalue.StringExact(fake.URL)),
			},
		},
		// Somebody sets a setting that isn't in the code.
		resource.TestStep{
			PreConfig:        func() { fake.change(map[string]any{"state": map[string]any{"limit": 5.0}}) },
			Config:           rewritingCode(rewrittenSettings),
			ConfigPlanChecks: noChanges,
		},
		// Somebody changes a setting that is in the code.
		resource.TestStep{
			PreConfig:        func() { fake.change(map[string]any{"state": map[string]any{"domain": "other.example"}}) },
			Config:           rewritingCode(rewrittenSettings),
			ConfigPlanChecks: anUpdate,
			Check:            domainIs("example.com"),
		},
		// Somebody resets a setting that is in the code.
		resource.TestStep{
			PreConfig:        func() { fake.change(map[string]any{"state": map[string]any{"domain": nil}}); fake.takeWrites() },
			Config:           rewritingCode(rewrittenSettings),
			ConfigPlanChecks: anUpdate,
			Check:            domainIs("example.com"),
		},
		// The domain leaves the code.
		resource.TestStep{
			PreConfig: func() { fake.takeWrites() },
			Config: rewritingCode(`
  settings = {
    regions = ["US-East", "eu-west"]
    filters = [{ name = "Example" }]
  }`),
			Check: resource.ComposeTestCheckFunc(domainIs(nil), fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{
					"expected_revision": float64(fake.only().revision - 1),
					"state": map[string]any{
						"regions": []any{"US-East", "eu-west"},
						"filters": []any{map[string]any{"name": "Example"}},
						"domain":  nil,
					},
				}})
			})),
		},
		// Null means the same as leaving it out, and so does no settings at all.
		resource.TestStep{
			Config: rewritingCode(`settings = { regions = null, filters = [{ name = "Example" }] }`),
			Check: fake.check(func() {
				if regions := fake.only().state["regions"]; !reflect.DeepEqual(regions, []any{}) {
					t.Errorf("the regions are %v", regions)
				}
			}),
		},
		resource.TestStep{
			Config: rewritingCode(""),
			Check: fake.check(func() {
				if current := fake.only(); !reflect.DeepEqual(current.state["filters"], []any{}) || current.state["limit"] != 5.0 {
					t.Errorf("the settings are %v", current.state)
				}
			}),
		},
	)
}

// Writing a default in the code changes nothing in Subimage, but from then on
// Terraform manages the setting. When it leaves the code, Terraform stops.
func TestConfigurationManagesADefaultThatIsInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	limitIs := func(value any) func() {
		return func() { fake.change(map[string]any{"state": map[string]any{"limit": value}}) }
	}
	without := rewritingCode(`settings = { domain = "example.com" }`)
	explicit := rewritingCode(`settings = { domain = "example.com", limit = 100 }`)
	fake.run(
		resource.TestStep{Config: without},
		resource.TestStep{Config: explicit},
		resource.TestStep{PreConfig: limitIs(5.0), Config: explicit, ConfigPlanChecks: anUpdate},
		resource.TestStep{Config: without},
		resource.TestStep{PreConfig: limitIs(5.0), Config: without, ConfigPlanChecks: noChanges},
	)
}

func TestConfigurationManagesOnlyTheSlotsInTheCode(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"], fake.credentials["crd_2"], fake.credentials["crd_3"] = true, true, true
	bindingsAre := func(want map[string]string) resource.TestCheckFunc {
		return fake.check(func() {
			if current := fake.only(); !maps.Equal(current.bindings, want) {
				t.Errorf("the slots are %v, want %v", current.bindings, want)
			}
		})
	}
	readOnly := rewritingCode(`credential_ids = { read = "crd_1" }`)
	bind := func(slot string, id any) func() {
		return func() {
			fake.change(map[string]any{"bindings": []any{map[string]any{"slot": slot, "credential_id": id}}})
			fake.takeWrites()
		}
	}
	fake.run(
		resource.TestStep{Config: rewritingCode(`credential_ids = { write = "crd_2", read = "crd_1" }`), Check: bindingsAre(map[string]string{"read": "crd_1", "write": "crd_2"})},
		resource.TestStep{
			PreConfig: func() { fake.takeWrites() },
			Config:    readOnly,
			Check: resource.ComposeTestCheckFunc(bindingsAre(map[string]string{"read": "crd_1"}), fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{
					"expected_revision": 1.0,
					"bindings":          []any{map[string]any{"slot": "write", "credential_id": nil}},
				}})
			})),
		},
		resource.TestStep{PreConfig: bind("write", "crd_3"), Config: readOnly, ConfigPlanChecks: noChanges},
		resource.TestStep{PreConfig: bind("read", nil), Config: readOnly, ConfigPlanChecks: anUpdate, Check: bindingsAre(map[string]string{"read": "crd_1", "write": "crd_3"})},
		resource.TestStep{Config: rewritingCode(""), Check: bindingsAre(map[string]string{"write": "crd_3"})},
		resource.TestStep{Config: rewritingCode(`credential_ids = { admin = "crd_1" }`), ExpectError: regexp.MustCompile(`has no slot\s+admin`)},
		resource.TestStep{Config: rewritingCode(`credential_ids = { read = "crd_9" }`), ExpectError: regexp.MustCompile(`was\s+deleted`)},
	)
	if len(fake.credentials) != 3 {
		t.Error("a credential was deleted")
	}
}

func TestConfigurationTurnsOffAndOn(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.run(
		resource.TestStep{
			Config: rewritingCode("enabled = false"),
			Check: fake.check(func() {
				if fake.only().enabled {
					t.Error("the configuration is on")
				}
				fake.takeWrites()
			}),
		},
		resource.TestStep{
			Config: rewritingCode(""),
			Check: fake.check(func() {
				fake.wantWrites(fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{"expected_revision": 1.0, "enabled": true}})
			}),
		},
		resource.TestStep{
			PreConfig:        func() { fake.change(map[string]any{"enabled": false}) },
			Config:           rewritingCode(""),
			ConfigPlanChecks: anUpdate,
		},
	)
}

func TestConfigurationStopsWhenSomebodyChangesItAfterThePlan(t *testing.T) {
	fake := newConfigurationFake(t)
	outposts := fake.addOutposts("alpha", "bravo")
	fake.run(
		resource.TestStep{Config: clustersCode(outposts)},
		resource.TestStep{
			PreConfig: func() {
				fake.beforePatch = func() { fake.configurations["cfg_1"].revision++ }
			},
			Config:      clustersCode(map[string]string{"alpha": "outpost-alpha"}),
			ExpectError: regexp.MustCompile(`(?s)changed after the plan.*Run\s+terraform\s+plan\s+again`),
		},
		resource.TestStep{
			PreConfig: func() {
				if current := fake.only(); !maps.Equal(current.outposts, outposts) {
					t.Errorf("the refused update changed the outposts to %v", current.outposts)
				}
			},
			Config: clustersCode(map[string]string{"alpha": "outpost-alpha"}),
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
			if writes := fake.takeWrites(); len(writes) != 2 {
				t.Errorf("the provider sent %d creates, want 2", len(writes))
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
		PreConfig: func() { fake.only(); clear(fake.configurations); fake.createStillRuns = false },
		Config:    noConfiguration,
	})
}

func TestConfigurationIsCreatedAgainWhenSomebodyDeletesIt(t *testing.T) {
	fake := newConfigurationFake(t)
	forget := func() { fake.mu.Lock(); clear(fake.configurations); fake.mu.Unlock() }
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:        forget,
			Config:           rewritingCode(""),
			ConfigPlanChecks: planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionCreate)),
		},
		// A delete of something that is gone succeeds.
		resource.TestStep{Config: noConfiguration, ConfigPlanChecks: planned(afterPlan(forget))},
	)
}

func TestConfigurationStopsOnAnotherTenant(t *testing.T) {
	fake := newConfigurationFake(t)
	other := newConfigurationFake(t)
	use := func(tenant *configurationFake) func() {
		return func() {
			t.Setenv("SUBIMAGE_ENDPOINT", tenant.URL)
			t.Setenv("SUBIMAGE_TOKEN_URL", tenant.URL+"/oauth2/token")
		}
	}
	belongs := regexp.MustCompile("belongs to another tenant")
	fake.run(
		resource.TestStep{PreConfig: use(fake), Config: rewritingCode("")},
		resource.TestStep{PreConfig: use(other), Config: rewritingCode("enabled = false"), ExpectError: belongs},
		resource.TestStep{PreConfig: use(fake), Config: rewritingCode("enabled = false"), ConfigPlanChecks: planned(afterPlan(use(other))), ExpectError: belongs},
		resource.TestStep{PreConfig: use(fake), Config: noConfiguration, ConfigPlanChecks: planned(afterPlan(use(other))), ExpectError: belongs},
		resource.TestStep{
			PreConfig:        use(fake),
			Config:           rewritingCode(""),
			ConfigPlanChecks: planned(plancheck.ExpectResourceAction(configurationAddress, plancheck.ResourceActionNoop)),
		},
	)
	other.wantWrites()
}

func TestConfigurationStopsOnAnOldVersion(t *testing.T) {
	fake := newConfigurationFake(t)
	old := func(is bool) func() { return func() { fake.old = is } }
	tooOld := regexp.MustCompile(`doesn't\s+have\s+/api/configurations,`)
	fake.run(
		resource.TestStep{PreConfig: old(true), Config: rewritingCode(""), ExpectError: tooOld},
		resource.TestStep{PreConfig: old(false), Config: rewritingCode("")},
		// The list of configurations is gone, which doesn't mean that this one is.
		resource.TestStep{PreConfig: old(true), Config: noConfiguration, ExpectError: tooOld},
		resource.TestStep{PreConfig: old(false), Config: rewritingCode(""), ConfigPlanChecks: noChanges},
	)
}

func TestConfigurationDeleteWaitsForARun(t *testing.T) {
	fake := newConfigurationFake(t)
	// The second try has only what the first one saved.
	fake.noRefresh = true
	fake.run(
		resource.TestStep{Config: rewritingCode("")},
		resource.TestStep{
			PreConfig:   func() { fake.runsLeft = -1; fake.takeWrites() },
			Config:      rewritingCode(""),
			Destroy:     true,
			ExpectError: regexp.MustCompile(`(?s)still running.*Apply\s+again\s+when\s+the\s+run\s+ends`),
		},
		resource.TestStep{
			PreConfig: func() {
				if fake.only().enabled {
					t.Error("a run can still start")
				}
				fake.runsLeft = 2
				fake.takeWrites()
			},
			Config:  rewritingCode(""),
			Destroy: true,
		},
	)
	// The first try turned it off, which made revision 2.
	off := fakeWrite{method: http.MethodPatch, path: "/api/configurations/cfg_1", body: map[string]any{"enabled": false, "expected_revision": 2.0}}
	remove := fakeWrite{method: http.MethodDelete, path: "/api/configurations/cfg_1", query: "delete_orphaned_credentials=false"}
	fake.wantWrites(off, remove, off, remove, off, remove)
}

func TestConfigurationDeleteStopsWhenSomebodyChangesItAfterThePlan(t *testing.T) {
	for name, enabled := range map[string]string{"on": "", "already off": "enabled = false"} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			code := rewritingCode(enabled)
			setLimit := func() { fake.change(map[string]any{"state": map[string]any{"limit": 5.0}}) }
			changed := regexp.MustCompile(`(?s)changed after the plan.*wasn't\s+deleted.*Run\s+terraform\s+plan\s+again`)
			fake.run(
				resource.TestStep{Config: code},
				resource.TestStep{Config: noConfiguration, ConfigPlanChecks: planned(afterPlan(setLimit)), ExpectError: changed},
				resource.TestStep{
					PreConfig: func() {
						if current := fake.only(); current.enabled != (enabled == "") || current.state["limit"] != 5.0 {
							t.Errorf("the refused delete left %+v", current)
						}
						for _, write := range fake.takeWrites() {
							if write.method == http.MethodDelete {
								t.Error("the provider sent a delete")
							}
						}
					},
					// Somebody changes it while the delete waits for a run.
					Config: noConfiguration,
					ConfigPlanChecks: planned(afterPlan(func() {
						fake.runsLeft = 1
						fake.afterDelete = func() { fake.configurations["cfg_1"].revision++ }
					})),
					ExpectError: changed,
				},
				resource.TestStep{Config: noConfiguration},
			)
		})
	}
}

func TestConfigurationRefusesBadCodeAtPlanTime(t *testing.T) {
	fake := newConfigurationFake(t)
	for name, test := range map[string]struct{ code, want string }{
		"a type that isn't turned on": {configurationCode("example.other", ""), `It\s+supports:\s+example.rewriting,\s+kubernetes.self_managed`},
		"an unknown setting":          {configurationCode("kubernetes.self_managed", `settings = { cluster = [] }`), `no setting named cluster.\s+Its\s+settings\s+are:\s+clusters`},
		"an unknown nested value":     {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha", region = "x" }] }`), `clusters\[0\]\s+has\s+no\s+value\s+named\s+region`},
		"a missing value":             {configurationCode("kubernetes.self_managed", `settings = { clusters = [{}] }`), `clusters\[0\]\s+needs\s+a\s+value\s+for\s+name`},
		"a bad name":                  {configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "a b" }] }`), `clusters\[0\].name\s+must\s+match`},
		"the wrong kind of value":     {configurationCode("kubernetes.self_managed", `settings = { clusters = "alpha" }`), `clusters\s+must\s+be\s+a\s+list`},
		"a computed setting":          {rewritingCode(`settings = { account_id = "123456789012" }`), `Subimage\s+sets\s+account_id\s+itself`},
		"settings that are a list":    {rewritingCode(`settings = ["alpha"]`), `settings\s+must\s+be\s+an\s+object`},
		"an empty ID":                 {rewritingCode(`credential_ids = { read = "" }`), `credential_ids\s+has\s+no\s+ID\s+for\s+read`},
	} {
		t.Run(name, func(t *testing.T) {
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: configurationProviders,
				Steps:                    []resource.TestStep{{Config: test.code, PlanOnly: true, ExpectError: regexp.MustCompile(test.want)}},
			})
		})
	}
	fake.wantWrites()
}

// The name and the ID of an outpost are unknown until the same apply makes it.
func TestConfigurationAcceptsUnknownValues(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	code := func(name string) string {
		return fmt.Sprintf(`
resource "terraform_data" "outpost" {
  input = { name = %q, id = "outpost-alpha" }
}
`, name) + configurationCode("kubernetes.self_managed", `
  settings           = { clusters = [{ name = terraform_data.outpost.output.name }] }
  target_outpost_ids = { alpha = terraform_data.outpost.output.id }`)
	}
	fake.run(
		resource.TestStep{Config: code("a b"), ExpectError: regexp.MustCompile(`clusters\[0\].name\s+must\s+match`)},
		resource.TestStep{
			Config: code("alpha"),
			Check: fake.check(func() {
				if current := fake.only(); current.outposts["alpha"] != "outpost-alpha" {
					t.Errorf("the outposts are %v", current.outposts)
				}
			}),
		},
	)
}

func TestConfigurationExplainsRefusedOutposts(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	code := func(cluster, id string) string {
		return configurationCode("kubernetes.self_managed", fmt.Sprintf(`
  settings           = { clusters = [{ name = "alpha" }] }
  target_outpost_ids = { %s = %q }`, cluster, id))
	}
	fake.run(
		resource.TestStep{Config: code("bravo", "outpost-bravo"), ExpectError: regexp.MustCompile(`must\s+also\s+be\s+in\s+settings`)},
		resource.TestStep{Config: code("alpha", "outpost-bravo"), ExpectError: regexp.MustCompile(`must\s+be\s+the\s+name\s+of\s+the\s+cluster`)},
		resource.TestStep{Config: code("alpha", "outpost-alpha")},
	)
}

// seed makes a configuration that Terraform doesn't know.
func (f *configurationFake) seed(typeID string, body map[string]any) {
	f.t.Helper()
	current := &fakeConfiguration{id: "cfg_1", typeID: typeID, enabled: true, state: map[string]any{}, bindings: map[string]string{}, outposts: map[string]string{}}
	if refusal := f.patch(current, body); refusal != nil {
		f.t.Fatal(refusal.message)
	}
	f.configurations["cfg_1"] = current
	f.made++
}

func importStep(code string) resource.TestStep {
	return resource.TestStep{Config: code, ResourceName: configurationAddress, ImportState: true, ImportStateId: "cfg_1", ImportStatePersist: true}
}

func TestConfigurationImportShowsNoChanges(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha", "bravo")
	fake.seed("kubernetes.self_managed", map[string]any{
		"state":              map[string]any{"clusters": []any{map[string]any{"name": "bravo"}, map[string]any{"name": "alpha"}}},
		"target_outpost_ids": map[string]any{"alpha": "outpost-alpha", "bravo": "outpost-bravo"},
	})
	code := clustersCode(map[string]string{"alpha": "outpost-alpha", "bravo": "outpost-bravo"})
	fake.run(importStep(code), resource.TestStep{
		Config: code, ConfigPlanChecks: noChanges,
		Check: fake.check(func() { fake.wantWrites() }),
	})
}

func TestConfigurationImportOfRewrittenSettings(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.credentials["crd_1"] = true
	fake.seed(rewritingType, map[string]any{
		"enabled":  false,
		"state":    map[string]any{"filters": []any{map[string]any{"name": "Example"}}, "domain": "example.com"},
		"bindings": []any{map[string]any{"slot": "read", "credential_id": "crd_1"}},
	})
	// The code can leave out what the server fills in, and can state a default.
	matching := rewritingCode(`
  enabled        = false
  settings       = { filters = [{ name = "Example" }], domain = "example.com", limit = 100 }
  credential_ids = { read = "crd_1" }`)
	fake.run(
		importStep(matching),
		resource.TestStep{Config: matching, ConfigPlanChecks: noChanges, Check: fake.check(func() { fake.wantWrites() })},
		resource.TestStep{Config: strings.Replace(matching, "false", "true", 1), ConfigPlanChecks: anUpdate},
	)
}

func TestConfigurationImportShowsSettingsThatTheCodeLeavesOut(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.seed(rewritingType, map[string]any{
		"enabled": false,
		"state":   map[string]any{"filters": []any{map[string]any{"name": "Example"}}, "domain": "example.com"},
	})
	less := rewritingCode(`settings = { filters = [{ name = "Example" }], limit = 100 }`)
	fake.run(
		importStep(less),
		resource.TestStep{
			Config: less, ConfigPlanChecks: anUpdate,
			Check: fake.check(func() {
				if current := fake.only(); current.state["domain"] != nil || !current.enabled {
					t.Errorf("the settings are %v", current.state)
				}
			}),
		},
		// After that update, Terraform ignores what isn't in the code.
		resource.TestStep{
			PreConfig: func() { fake.change(map[string]any{"state": map[string]any{"domain": "other.example"}}) },
			Config:    less, ConfigPlanChecks: noChanges,
		},
		resource.TestStep{
			PreConfig: func() { fake.change(map[string]any{"state": map[string]any{"limit": 7.0}}) },
			Config:    less, ConfigPlanChecks: anUpdate,
		},
	)
}

// The plan has to show the outposts that the apply clears.
func TestConfigurationImportShowsOutpostsThatTheCodeLeavesOut(t *testing.T) {
	fake := newConfigurationFake(t)
	fake.addOutposts("alpha")
	fake.seed("kubernetes.self_managed", map[string]any{
		"state":              map[string]any{"clusters": []any{map[string]any{"name": "alpha"}}},
		"target_outpost_ids": map[string]any{"alpha": "outpost-alpha"},
	})
	code := configurationCode("kubernetes.self_managed", `settings = { clusters = [{ name = "alpha" }] }`)
	fake.run(importStep(code), resource.TestStep{
		Config: code, ConfigPlanChecks: planned(onlyClusterChanges("alpha")),
		Check: fake.check(func() {
			if current := fake.only(); len(current.outposts) != 0 {
				t.Errorf("the outposts are %v", current.outposts)
			}
		}),
	})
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
	code := func(old, new string) string {
		block := `
resource "subimage_configuration" %q {
  type               = "kubernetes.self_managed"
  settings           = { clusters = [for name in %s : { name = name }] }
  target_outpost_ids = { for name in %s : name => "outpost-${name}" }
  %s
}
`
		// The older configuration keeps a cluster that both have, so the order matters.
		return fmt.Sprintf(block, "old", old, old, "") + fmt.Sprintf(block, "new", new, new, "depends_on = [subimage_configuration.old]")
	}
	fake.run(
		resource.TestStep{Config: code(`["alpha", "bravo"]`, `["charlie"]`)},
		resource.TestStep{
			PreConfig: func() { fake.takeWarnings(&fake.applyWarnings) },
			Config:    code(`["alpha", "bravo"]`, `["charlie", "bravo"]`),
			Check: fake.check(func() {
				if got := fake.takeWarnings(&fake.applyWarnings); !strings.Contains(got, "- bravo is read by cfg_1.") || strings.Contains(got, "no outpost") {
					t.Errorf("the warnings are %q", got)
				}
			}),
		},
		resource.TestStep{Config: code(`["alpha"]`, `["charlie", "bravo"]`), Check: fake.check(func() {
			count := map[string]int{}
			for _, current := range fake.configurations {
				for _, name := range clusterNames(current.state) {
					count[name]++
				}
			}
			if !maps.Equal(count, map[string]int{"alpha": 1, "bravo": 1, "charlie": 1}) {
				t.Errorf("the clusters are %v", count)
			}
		})},
	)
}

// Subimage gives a cluster only to a configuration that is on and complete. So
// without outposts, neither of these has the cluster.
func TestConfigurationWarnings(t *testing.T) {
	const missing, covered = "Choose the outpost that reaches alpha.", "alpha is read by cfg_1."
	for name, test := range map[string]struct {
		first, second map[string]string
		want          []string
	}{
		"neither has an outpost":    {nil, nil, []string{missing}},
		"only the first has one":    {map[string]string{"alpha": "outpost-alpha"}, nil, []string{missing, covered}},
		"only the second has one":   {nil, map[string]string{"alpha": "outpost-alpha"}, nil},
		"both of them have the one": {map[string]string{"alpha": "outpost-alpha"}, map[string]string{"alpha": "outpost-alpha"}, []string{covered}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			state := map[string]any{"clusters": []any{map[string]any{"name": "alpha"}}}
			second := &fakeConfiguration{id: "cfg_2", typeID: "kubernetes.self_managed", enabled: true, state: state, outposts: test.second}
			fake.configurations["cfg_1"] = &fakeConfiguration{id: "cfg_1", typeID: "kubernetes.self_managed", enabled: true, state: state, outposts: test.first}
			fake.configurations["cfg_2"] = second
			raw, err := json.Marshal(fake.view(second))
			if err != nil {
				t.Fatal(err)
			}
			var answer api.ConfigurationResponse
			if err := json.Unmarshal(raw, &answer); err != nil {
				t.Fatal(err)
			}
			warnings := configurationWarnings(&answer)
			if len(warnings) != len(test.want) || warnings.HasError() {
				t.Fatalf("got %v, want %d warnings", warnings, len(test.want))
			}
			for i, want := range test.want {
				if !strings.Contains(warnings[i].Detail(), want) {
					t.Errorf("warning %d is %q, want %q in it", i, warnings[i].Detail(), want)
				}
			}
		})
	}
}

// Terraform ignores what isn't in the code. When the code starts to manage it, the
// plan shows an addition, although the apply replaces what somebody else put there.
func TestConfigurationWarnsBeforeItReplacesAValue(t *testing.T) {
	const cluster, rewriting = "kubernetes.self_managed", rewritingType
	alpha := map[string]any{
		"state":              map[string]any{"clusters": []any{map[string]any{"name": "alpha"}}},
		"target_outpost_ids": map[string]any{"alpha": "outpost-alpha"},
	}
	domain := map[string]any{"state": map[string]any{"domain": "example.com"}}
	bound := map[string]any{"bindings": []any{map[string]any{"slot": "read", "credential_id": "crd_1"}}}
	for name, test := range map[string]struct {
		typeID, before string
		outside        map[string]any
		after          string
		want           []string // Nothing here means no warning.
	}{
		"a cluster goes": {cluster, "", alpha, `settings = { clusters = [{ name = "bravo" }] }`,
			[]string{"- settings.clusters loses alpha\n", "next run deletes its data"}},
		"a cluster and its outpost go": {cluster, "", alpha, `
  settings           = { clusters = [{ name = "bravo" }] }
  target_outpost_ids = { bravo = "outpost-bravo" }`,
			[]string{"- settings.clusters loses alpha\n", "- target_outpost_ids loses the outpost of alpha\n"}},
		"only an outpost goes": {cluster, `settings = { clusters = [{ name = "alpha" }] }`, alpha, `
  settings           = { clusters = [{ name = "alpha" }] }
  target_outpost_ids = {}`,
			[]string{"- target_outpost_ids loses the outpost of alpha\n"}},
		"an unknown cluster": {cluster, "", alpha, `settings = { clusters = [{ name = terraform_data.new.output }] }`,
			[]string{"- settings.clusters loses alpha\n", "doesn't know all of the new values yet"}},
		"unknown settings": {cluster, "", alpha, `settings = terraform_data.new.output == "" ? null : { clusters = [{ name = terraform_data.new.output }] }`,
			[]string{"- settings.clusters loses alpha\n", "doesn't know all of the new values yet"}},
		"the same cluster": {cluster, "", alpha, `
  settings           = { clusters = [{ name = "alpha" }] }
  target_outpost_ids = { alpha = "outpost-alpha" }`, nil},
		"a cluster is added": {cluster, "", nil, `
  settings           = { clusters = [{ name = "bravo" }] }
  target_outpost_ids = { bravo = "outpost-bravo" }`, nil},
		"a setting":                    {rewriting, "", domain, `settings = { domain = "other.example" }`, []string{"- settings.domain\n"}},
		"a setting gets its default":   {rewriting, "", map[string]any{"state": map[string]any{"limit": 5.0}}, `settings = { limit = 100 }`, []string{"- settings.limit\n"}},
		"another setting":              {rewriting, "", domain, `settings = { limit = 7 }`, nil},
		"a setting already in state":   {rewriting, `settings = { domain = "a.example" }`, domain, `settings = { domain = "b.example" }`, nil},
		"a credential":                 {rewriting, "", bound, `credential_ids = { read = "crd_2" }`, []string{"- credential_ids.read loses crd_1\n"}},
		"the same credential":          {rewriting, "", bound, `credential_ids = { read = "crd_1" }`, nil},
		"a credential in another slot": {rewriting, "", bound, `credential_ids = { write = "crd_2" }`, nil},
		"a slot already in state":      {rewriting, `credential_ids = { read = "crd_2" }`, bound, `credential_ids = { read = "crd_2", write = "crd_2" }`, nil},
		"one of two clusters goes": {cluster, "", map[string]any{"state": map[string]any{"clusters": []any{map[string]any{"name": "alpha"}, map[string]any{"name": "charlie"}}}},
			`settings = { clusters = [{ name = "alpha" }, { name = "bravo" }] }`, []string{"- settings.clusters loses charlie\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newConfigurationFake(t)
			fake.addOutposts("alpha", "bravo")
			fake.credentials["crd_1"], fake.credentials["crd_2"] = true, true
			after := configurationCode(test.typeID, test.after)
			if strings.Contains(after, "terraform_data.new") {
				after += "resource \"terraform_data\" \"new\" { input = \"bravo\" }\n"
			}
			warnings := ""
			fake.run(
				resource.TestStep{Config: configurationCode(test.typeID, test.before)},
				resource.TestStep{
					PreConfig: func() {
						if test.outside != nil {
							fake.change(test.outside)
						}
						fake.takeWarnings(&fake.planWarnings)
					},
					Config:           after,
					ConfigPlanChecks: planned(afterPlan(func() { warnings = fake.takeWarnings(&fake.planWarnings) })),
				},
				// Terraform manages the value now, so it isn't a surprise anymore.
				resource.TestStep{PreConfig: func() { fake.takeWarnings(&fake.planWarnings) }, Config: after, ConfigPlanChecks: noChanges},
			)
			for _, want := range test.want {
				if !strings.Contains(warnings, want) {
					t.Errorf("the plan warns %q, want %q in it", warnings, want)
				}
			}
			if len(test.want) == 0 && warnings != "" {
				t.Errorf("the plan warns %q", warnings)
			}
			if again := fake.takeWarnings(&fake.planWarnings); again != "" {
				t.Errorf("the plan after the apply warns %q", again)
			}
		})
	}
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
