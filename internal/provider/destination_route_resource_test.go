package provider

import (
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestDestinationRouteSavesEverySetting(t *testing.T) {
	for name, test := range map[string]struct{ settings, want string }{
		"slack": {
			`slack = { channel = "C0123456789", channel_name = "alerts" }`,
			`{"destination":"slack","enabled":true,"filter":null,"name":"Test route","settings":{"channel":"C0123456789","channel_name":"alerts"}}`,
		},
		"email": {
			`email = { recipients = ["b@example.com", "a@example.com"] }`,
			`{"destination":"email","enabled":true,"filter":null,"name":"Test route","settings":{"recipients":["a@example.com","b@example.com"]}}`,
		},
		"webhook": {
			`webhook = { url = "https://example.com/hook" }`,
			`{"destination":"webhook","enabled":true,"filter":null,"name":"Test route","settings":{"url":"https://example.com/hook"}}`,
		},
		"linear": {
			`linear = { team_id = "team-1", team_name = "Security", project_id = "project-1", project_name = "Fixes" }`,
			`{"destination":"linear","enabled":true,"filter":null,"name":"Test route","settings":{"projectId":"project-1","project_name":"Fixes","teamId":"team-1","team_name":"Security"}}`,
		},
		"jira": {
			`jira = { project_key = "SEC", issue_type = "Bug", cloud_id = "cloud-1", priority_id = "2", priority_name = "High", done_transition_name = "Closed" }`,
			`{"destination":"jira","enabled":true,"filter":null,"name":"Test route","settings":{"cloudId":"cloud-1","doneTransitionName":"Closed","issueType":"Bug","priorityId":"2","priorityName":"High","projectKey":"SEC"}}`,
		},
		"jira with only a project": {
			`jira = { project_key = "SEC" }`,
			`{"destination":"jira","enabled":true,"filter":null,"name":"Test route","settings":{"doneTransitionName":"Done","issueType":"Task","projectKey":"SEC"}}`,
		},
		"filter": {
			`enabled = false
			slack  = { channel = "C0123456789" }
			filter = {
				mode = "match_any"
				conditions = [
					{ field = "priority_score", operator = "gte", value = 0 },
					{ field = "exposure", operator = "in", values = ["reachable", "internet_exposed"] },
				]
			}`,
			`{"destination":"slack","enabled":false,"filter":{"conditions":[{"field":"priority_score","operator":"gte","value":0},{"field":"exposure","operator":"in","value":["internet_exposed","reachable"]}],"mode":"match_any"},"name":"Test route","settings":{"channel":"C0123456789"}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newDestinationRouteAPI(t)
			config := destinationRoute("Test route", test.settings)

			runDestinationRouteTest(t, fake,
				resource.TestStep{Config: config, Check: fake.holds(test.want)},
				// Fails if the plan after the import holds a change.
				resource.TestStep{
					Config: config, ResourceName: "subimage_destination_route.test",
					ImportState: true, ImportStateId: "route-1", ImportStateKind: resource.ImportBlockWithID,
				},
			)
		})
	}
}

func TestDestinationRouteUpdateKeepsTheRoute(t *testing.T) {
	fake := newDestinationRouteAPI(t)

	runDestinationRouteTest(t, fake,
		resource.TestStep{Config: destinationRoute("Old name", `
			slack  = { channel = "C0123456789", channel_name = "alerts" }
			filter = { conditions = [{ field = "priority_score", operator = "gte", value = 80 }] }
		`)},
		// The settings that are gone from the code are gone from the tenant.
		resource.TestStep{
			Config:           destinationRoute("New name", `slack = { channel = "C0123456789" }`),
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionUpdate),
			Check:            fake.holds(`{"destination":"slack","enabled":true,"filter":null,"name":"New name","settings":{"channel":"C0123456789"}}`),
		},
		resource.TestStep{
			Config:           destinationRoute("New name", `email = { recipients = ["a@example.com"] }`),
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionUpdate),
			Check:            fake.holds(`{"destination":"email","enabled":true,"filter":null,"name":"New name","settings":{"recipients":["a@example.com"]}}`),
		},
	)
}

func TestDestinationRouteDestroyDeletesTheRoute(t *testing.T) {
	fake := newDestinationRouteAPI(t)

	// The test ends with a destroy.
	runDestinationRouteTest(t, fake, resource.TestStep{Config: destinationRoute("Test route", `slack = { channel = "C0123456789" }`)})

	if err := fake.holds()(nil); err != nil {
		t.Error(err)
	}
}

func TestDestinationRouteExampleInTheDocs(t *testing.T) {
	example, err := os.ReadFile("../../examples/resources/subimage_destination_route/resource.tf")
	if err != nil {
		t.Fatal(err)
	}

	runDestinationRouteTest(t, newDestinationRouteAPI(t), resource.TestStep{Config: string(example)})
}

func TestDestinationRouteChangedInTheUIIsRestored(t *testing.T) {
	config := destinationRoute("Test route", `slack = { channel = "C0123456789" }`)
	want := `{"destination":"slack","enabled":true,"filter":null,"name":"Test route","settings":{"channel":"C0123456789"}}`

	for name, change := range map[string]func(*destinationRouteAPI){
		"turned off": func(fake *destinationRouteAPI) { fake.set("Test route", "enabled", false) },
		"another channel": func(fake *destinationRouteAPI) {
			fake.set("Test route", "settings", map[string]any{"channel": "C9876543210"})
		},
		"deleted": func(fake *destinationRouteAPI) { fake.clear() },
		"another destination": func(fake *destinationRouteAPI) {
			fake.set("Test route", "destination", "email")
			fake.set("Test route", "settings", map[string]any{"recipients": []any{"a@example.com"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newDestinationRouteAPI(t)
			runDestinationRouteTest(t, fake,
				resource.TestStep{Config: config},
				resource.TestStep{PreConfig: func() { change(fake) }, Config: config, Check: fake.holds(want)},
			)
		})
	}
}

func TestDestinationRouteRecipientsInAnotherOrderAreNotAChange(t *testing.T) {
	fake := newDestinationRouteAPI(t)
	config := destinationRoute("Test route", `email = { recipients = ["a@example.com", "b@example.com"] }`)

	runDestinationRouteTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() {
				fake.set("Test route", "settings", map[string]any{"recipients": []any{"b@example.com", "a@example.com", "b@example.com"}})
			},
			Config:           config,
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestDestinationRouteChangedAfterThePlanIsNotOverwritten(t *testing.T) {
	fake := newDestinationRouteAPI(t)

	runDestinationRouteTest(t, fake,
		resource.TestStep{Config: destinationRoute("Old name", `slack = { channel = "C0123456789" }`)},
		resource.TestStep{
			Config:           destinationRoute("New name", `slack = { channel = "C0123456789" }`),
			ConfigPlanChecks: afterPlan(func() { fake.set("Old name", "enabled", false) }),
			ExpectError:      regexp.MustCompile("changed after the plan"),
		},
		resource.TestStep{
			Config:           destinationRoute("Old name", "enabled = false\nslack = { channel = \"C0123456789\" }"),
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestDestinationRouteDeletedAfterThePlan(t *testing.T) {
	config := destinationRoute("Old name", `slack = { channel = "C0123456789" }`)

	t.Run("stops an update", func(t *testing.T) {
		fake := newDestinationRouteAPI(t)
		runDestinationRouteTest(t, fake,
			resource.TestStep{Config: config},
			resource.TestStep{
				Config:           destinationRoute("New name", `slack = { channel = "C0123456789" }`),
				ConfigPlanChecks: afterPlan(fake.clear),
				ExpectError:      regexp.MustCompile("deleted after the plan"),
			},
		)
	})
	t.Run("doesn't stop a destroy", func(t *testing.T) {
		fake := newDestinationRouteAPI(t)
		runDestinationRouteTest(t, fake,
			resource.TestStep{Config: config},
			resource.TestStep{Config: config, Destroy: true, ConfigPlanChecks: afterPlan(fake.clear)},
		)
	})
}

func TestDestinationRouteCreateWithALostAnswerMakesOneRoute(t *testing.T) {
	fake := newDestinationRouteAPI(t)
	fake.onCreate = func(w http.ResponseWriter) bool {
		fake.onCreate = nil
		hangUp(w)
		return true
	}

	runDestinationRouteTest(t, fake, resource.TestStep{
		Config: destinationRoute("Test route", `slack = { channel = "C0123456789" }`),
		Check:  fake.holds(`{"destination":"slack","enabled":true,"filter":null,"name":"Test route","settings":{"channel":"C0123456789"}}`),
	})
}

func TestDestinationRouteCreateThatNeverGetsAnAnswerSaysToLookForTheRoute(t *testing.T) {
	fake := newDestinationRouteAPI(t)
	fake.onCreate = func(w http.ResponseWriter) bool {
		refuseDestinationRoute(w, 500, "internal_error", "Something went wrong", nil)
		return true
	}

	runDestinationRouteTest(t, fake, resource.TestStep{
		Config:      destinationRoute("Test route", `slack = { channel = "C0123456789" }`),
		ExpectError: regexp.MustCompile(`(?s)may\s+have\s+created.*look\s+for\s+a\s+route`),
	})
}

func TestDestinationRouteRefusalNamesTheSetting(t *testing.T) {
	runDestinationRouteTest(t, newDestinationRouteAPI(t), resource.TestStep{
		Config: destinationRoute("Test route", `
			slack  = { channel = "C0123456789" }
			filter = { conditions = [{ field = "exposure", operator = "eq", values = ["reachable"] }] }
		`),
		ExpectError: regexp.MustCompile(`(?s)Can't create the route.*conditions`),
	})
}

func TestDestinationRouteSettingsThatStopThePlan(t *testing.T) {
	for name, test := range map[string]struct{ settings, want string }{
		"no destination": {``, "(?i)exactly one of"},
		"two destinations": {`slack = { channel = "C0123456789" }
			email = { recipients = ["a@example.com"] }`, "(?i)exactly one of"},
		"no recipients": {`email = { recipients = [] }`, "at least 1"},
		"HTTP webhook":  {`webhook = { url = "http://example.com" }`, "must start with https://"},
		"no conditions": {`slack = { channel = "C0123456789" }
			filter = { conditions = [] }`, "at least 1"},
		"value and values": {`slack = { channel = "C0123456789" }
			filter = { conditions = [{ field = "priority_score", operator = "eq", value = 1, values = ["a"] }] }`, "(?i)attribute"},
		"no value": {`slack = { channel = "C0123456789" }
			filter = { conditions = [{ field = "priority_score", operator = "eq" }] }`, "(?i)attribute"},
	} {
		t.Run(name, func(t *testing.T) {
			runDestinationRouteTest(t, newDestinationRouteAPI(t), resource.TestStep{
				Config: destinationRoute("Test route", test.settings), PlanOnly: true, ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

func TestDestinationRouteValuesThatOnlyTheApplyKnowsDoNotStopThePlan(t *testing.T) {
	fake := newDestinationRouteAPI(t)

	runDestinationRouteTest(t, fake, resource.TestStep{
		Config: `resource "terraform_data" "channel" { input = "C0123456789" }` +
			destinationRoute("Test route", `slack = { channel = terraform_data.channel.output }`),
		Check: fake.holds(`{"destination":"slack","enabled":true,"filter":null,"name":"Test route","settings":{"channel":"C0123456789"}}`),
	})
}

func TestDestinationRouteImportThatIsRefused(t *testing.T) {
	for name, test := range map[string]struct{ id, want string }{
		"ID that no route can have": {"..", "Not the ID of a route"},
		"missing route":             {"missing", "non-existent remote object"},
		"export":                    {"export", "can't manage this route"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newDestinationRouteAPI(t)
			fake.save("export", "Audit trail", "s3", map[string]any{"s3_uri": "s3://example"})
			runDestinationRouteTest(t, fake, resource.TestStep{
				Config:       destinationRoute("Test route", `slack = { channel = "C0123456789" }`),
				ResourceName: "subimage_destination_route.test", ImportState: true, ImportStateId: test.id, ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

func TestDestinationRouteIsNotCreatedAgainInAnotherTenant(t *testing.T) {
	first, second := newDestinationRouteAPI(t), newDestinationRouteAPI(t)
	config := destinationRoute("Test route", `slack = { channel = "C0123456789" }`)

	runDestinationRouteTest(t, first,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig:   func() { t.Setenv("SUBIMAGE_ENDPOINT", second.URL) },
			Config:      config,
			ExpectError: regexp.MustCompile("belongs to another tenant"),
		},
		// Nothing to do means that the state still has the route.
		resource.TestStep{
			PreConfig:        func() { t.Setenv("SUBIMAGE_ENDPOINT", first.URL) },
			Config:           config,
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestDestinationRouteInAnOldTenantStaysInTheState(t *testing.T) {
	fake := newDestinationRouteAPI(t)
	config := destinationRoute("Test route", `slack = { channel = "C0123456789" }`)

	runDestinationRouteTest(t, fake,
		resource.TestStep{Config: config},
		// Without its block, the route is only read before its deletion is planned.
		resource.TestStep{
			PreConfig:   func() { fake.old = true },
			Config:      `provider "subimage" {}`,
			ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/destinations/routes`),
		},
		resource.TestStep{
			PreConfig:        func() { fake.old = false },
			Config:           config,
			ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionNoop),
		},
	)
}

// TestAccDestinationRoute needs TF_ACC=1 and the SUBIMAGE_ environment variables of
// a test tenant. The route is off, so that the tenant sends nothing.
func TestAccDestinationRoute(t *testing.T) {
	name := "tf-acc-" + acctest.RandString(10)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: customRuleProvider,
		Steps: []resource.TestStep{
			{Config: destinationRoute(name, `
				enabled = false
				jira    = { project_key = "SEC" }
				filter  = { conditions = [{ field = "exposure", operator = "in", values = ["reachable", "internet_exposed"] }] }
			`)},
			{ResourceName: "subimage_destination_route.test", ImportState: true, ImportStateVerify: true},
			{
				Config: destinationRoute(name, `
					enabled = false
					email   = { recipients = ["b@example.com", "a@example.com"] }
				`),
				ConfigPlanChecks: destinationRoutePlan(plancheck.ResourceActionUpdate),
			},
			{ResourceName: "subimage_destination_route.test", ImportState: true, ImportStateVerify: true},
		},
	})
}

func runDestinationRouteTest(t *testing.T, fake *destinationRouteAPI, steps ...resource.TestStep) {
	t.Helper()
	setDestinationRouteTenant(t, fake)
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: customRuleProvider, Steps: steps})
}

func destinationRoute(name, settings string) string {
	return fmt.Sprintf(`
		resource "subimage_destination_route" "test" {
			name = %q
			%s
		}
	`, name, settings)
}

func destinationRoutePlan(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("subimage_destination_route.test", action)}}
}

// holds checks the tenant, and not the state.
func (f *destinationRouteAPI) holds(want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := f.held(); !reflect.DeepEqual(got, append([]string{}, want...)) {
			return fmt.Errorf("the tenant holds %s, want %s", got, want)
		}
		return nil
	}
}
