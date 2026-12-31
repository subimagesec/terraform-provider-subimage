package provider

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

const (
	allNotificationSettings = `
		slack             = { enabled = false, channels = ["#b", "#a"] }
		email             = { recipients = ["a@example.com"] }
		webhook           = { url = "https://example.com/hook" }
		stale_after_hours = 48
	`
	allNotificationSettingsHeld = `{"slack":{"enabled":false,"channels":["#a","#b"]},"email":{"enabled":true,"recipients":["a@example.com"]},"webhook":{"enabled":true,"url":"https://example.com/hook"},"stale_after_hours":48}`
	emailNotificationSettings   = `{"slack":{"enabled":false,"channels":[]},"email":{"enabled":true,"recipients":["a@example.com"]},"webhook":{"enabled":false,"url":null},"stale_after_hours":24}`
	otherNotificationSettings   = `{"slack":{"enabled":true,"channels":["#other"]},"email":{"enabled":false,"recipients":[]},"webhook":{"enabled":false,"url":null},"stale_after_hours":24}`
)

func TestNotificationSettingsSaveEverySetting(t *testing.T) {
	for name, test := range map[string]struct{ settings, want string }{
		"all":  {allNotificationSettings, allNotificationSettingsHeld},
		"none": {``, noNotificationSettings},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newNotificationSettingsAPI(t)
			config := notificationSettings(test.settings)

			runNotificationSettingsTest(t, fake,
				resource.TestStep{Config: config, Check: fake.holds(test.want)},
				// Fails if the plan after the import holds a change.
				resource.TestStep{
					Config: config, ResourceName: "subimage_notification_settings.test",
					ImportState: true, ImportStateId: "settings", ImportStateKind: resource.ImportBlockWithID,
				},
			)
		})
	}
}

func TestNotificationSettingsUpdateRemovesWhatTheCodeLeavesOut(t *testing.T) {
	fake := newNotificationSettingsAPI(t)

	runNotificationSettingsTest(t, fake,
		resource.TestStep{Config: notificationSettings(allNotificationSettings)},
		resource.TestStep{
			Config:           notificationSettings(`email = { recipients = ["a@example.com"] }`),
			ConfigPlanChecks: notificationSettingsPlan(plancheck.ResourceActionUpdate),
			Check:            fake.holds(emailNotificationSettings),
		},
		resource.TestStep{Config: notificationSettings(``), Check: fake.holds(noNotificationSettings)},
	)
}

func TestNotificationSettingsStayAfterADestroy(t *testing.T) {
	fake := newNotificationSettingsAPI(t)

	// The test ends with a destroy.
	runNotificationSettingsTest(t, fake, resource.TestStep{Config: notificationSettings(allNotificationSettings)})

	if err := fake.holds(allNotificationSettingsHeld)(nil); err != nil {
		t.Error(err)
	}
}

func TestNotificationSettingsExampleInTheDocs(t *testing.T) {
	example, err := os.ReadFile("../../examples/resources/subimage_notification_settings/resource.tf")
	if err != nil {
		t.Fatal(err)
	}

	runNotificationSettingsTest(t, newNotificationSettingsAPI(t), resource.TestStep{Config: string(example)})
}

func TestNotificationSettingsCreateDoesNotOverwriteSettings(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	fake.save(otherNotificationSettings)

	runNotificationSettingsTest(t, fake, resource.TestStep{
		Config:      notificationSettings(allNotificationSettings),
		ExpectError: regexp.MustCompile("already has notification settings"),
	})

	if err := fake.holds(otherNotificationSettings)(nil); err != nil {
		t.Error(err)
	}
}

func TestNotificationSettingsCreateTakesOverTheSameSettings(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	fake.save(allNotificationSettingsHeld)

	runNotificationSettingsTest(t, fake, resource.TestStep{
		Config: notificationSettings(allNotificationSettings), Check: fake.holds(allNotificationSettingsHeld),
	})
}

func TestNotificationSettingsChangedInTheUIAreRestored(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	config := notificationSettings(allNotificationSettings)

	runNotificationSettingsTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() { fake.save(otherNotificationSettings) }, Config: config, Check: fake.holds(allNotificationSettingsHeld),
		},
		// Settings from an older version of Subimage can repeat an address.
		resource.TestStep{
			PreConfig: func() {
				fake.save(`{"slack":{"enabled":false,"channels":["#b","#a","#b"]},"email":{"enabled":true,"recipients":["a@example.com"]},"webhook":{"enabled":true,"url":"https://example.com/hook"},"stale_after_hours":48}`)
			},
			Config: config, ConfigPlanChecks: notificationSettingsPlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestNotificationSettingsChangedAfterThePlanAreNotOverwritten(t *testing.T) {
	fake := newNotificationSettingsAPI(t)

	runNotificationSettingsTest(t, fake,
		resource.TestStep{Config: notificationSettings(`email = { recipients = ["a@example.com"] }`)},
		resource.TestStep{
			Config:           notificationSettings(allNotificationSettings),
			ConfigPlanChecks: afterPlan(func() { fake.save(otherNotificationSettings) }),
			ExpectError:      regexp.MustCompile("changed after the plan"),
		},
		resource.TestStep{
			Config:           notificationSettings(`slack = { channels = ["#other"] }`),
			ConfigPlanChecks: notificationSettingsPlan(plancheck.ResourceActionNoop),
		},
	)
}

func TestNotificationSettingsChangedDuringTheSaveAreNotOverwritten(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	fake.onSave = func(w http.ResponseWriter) bool {
		fake.onSave = nil
		refuseNotificationSettings(w, 409, "notification_settings_changed", nil)
		channel, off := "#other", false
		fake.settings.Slack.Enabled, fake.settings.Slack.Channels = &off, []string{channel}
		return true
	}

	runNotificationSettingsTest(t, fake, resource.TestStep{
		Config:      notificationSettings(`email = { recipients = ["a@example.com"] }`),
		ExpectError: regexp.MustCompile("changed after the plan"),
	})
}

// The client sends a request again when the answer is lost. The first one already
// moved the revision, so the second one is refused.
func TestNotificationSettingsSaveWithALostAnswer(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	fake.onSave = func(w http.ResponseWriter) bool {
		fake.onSave = nil
		hangUp(w)
		return true
	}

	runNotificationSettingsTest(t, fake, resource.TestStep{
		Config: notificationSettings(allNotificationSettings), Check: fake.holds(allNotificationSettingsHeld),
	})
}

func TestNotificationSettingsThatStopThePlan(t *testing.T) {
	for name, test := range map[string]struct{ settings, want string }{
		"no channels":  {`slack = { channels = [] }`, "at least 1"},
		"HTTP webhook": {`webhook = { url = "http://example.com" }`, "must start with https://"},
		"zero hours":   {`stale_after_hours = 0`, "between 1 and 720"},
	} {
		t.Run(name, func(t *testing.T) {
			runNotificationSettingsTest(t, newNotificationSettingsAPI(t), resource.TestStep{
				Config: notificationSettings(test.settings), PlanOnly: true, ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

func TestNotificationSettingsImportWithAnotherID(t *testing.T) {
	runNotificationSettingsTest(t, newNotificationSettingsAPI(t), resource.TestStep{
		Config: notificationSettings(``), ResourceName: "subimage_notification_settings.test",
		ImportState: true, ImportStateId: "other", ExpectError: regexp.MustCompile(`Use "settings"`),
	})
}

func TestNotificationSettingsInAnotherTenant(t *testing.T) {
	first, second := newNotificationSettingsAPI(t), newNotificationSettingsAPI(t)
	config := notificationSettings(allNotificationSettings)

	runNotificationSettingsTest(t, first,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() { t.Setenv("SUBIMAGE_ENDPOINT", second.URL) }, Config: config,
			ExpectError: regexp.MustCompile("belongs to another tenant"),
		},
		resource.TestStep{PreConfig: func() { t.Setenv("SUBIMAGE_ENDPOINT", first.URL) }, Config: config},
	)
}

func TestNotificationSettingsInAnOldTenant(t *testing.T) {
	for name, age := range map[string]func(*notificationSettingsAPI){
		"without the path":  func(fake *notificationSettingsAPI) { fake.missing = true },
		"without revisions": func(fake *notificationSettingsAPI) { fake.old = true },
	} {
		t.Run(name, func(t *testing.T) {
			fake := newNotificationSettingsAPI(t)
			age(fake)
			runNotificationSettingsTest(t, fake, resource.TestStep{
				Config: notificationSettings(``), PlanOnly: true, ExpectError: regexp.MustCompile(`Your tenant needs a newer version`),
			})
		})
	}
}

func TestNotificationSettingsWithoutTheAdminRoleStopThePlan(t *testing.T) {
	fake := newNotificationSettingsAPI(t)
	fake.viewer = true

	runNotificationSettingsTest(t, fake, resource.TestStep{
		Config: notificationSettings(``), PlanOnly: true, ExpectError: regexp.MustCompile(`(?s)needs another role.*admin\s+role\s+for\s+notification\s+settings`),
	})
}

// TestAccNotificationSettings needs TF_ACC=1 and the SUBIMAGE_ environment variables
// of a test tenant without notification settings. Every channel is off, so that the
// tenant sends nothing.
func TestAccNotificationSettings(t *testing.T) {
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: customRuleProvider,
		Steps: []resource.TestStep{
			{Config: notificationSettings(`
				slack             = { enabled = false, channels = ["#b", "#a"] }
				email             = { enabled = false, recipients = ["b@example.com", "a@example.com"] }
				webhook           = { enabled = false, url = "https://example.com/hook" }
				stale_after_hours = 48
			`)},
			// The settings stay after the destroy, so the last step empties them.
			{Config: notificationSettings(``), ConfigPlanChecks: notificationSettingsPlan(plancheck.ResourceActionUpdate)},
		},
	})
}

func runNotificationSettingsTest(t *testing.T, fake *notificationSettingsAPI, steps ...resource.TestStep) {
	t.Helper()
	setNotificationSettingsTenant(t, fake)
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: customRuleProvider, Steps: steps})
}

func notificationSettings(settings string) string {
	return fmt.Sprintf("resource \"subimage_notification_settings\" \"test\" {\n%s\n}\n", settings)
}

func notificationSettingsPlan(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction("subimage_notification_settings.test", action)}}
}

// holds checks the tenant, and not the state.
func (f *notificationSettingsAPI) holds(want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got := f.held(); got != want {
			return fmt.Errorf("the tenant holds %s, want %s", got, want)
		}
		return nil
	}
}
