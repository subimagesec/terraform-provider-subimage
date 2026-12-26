package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

const (
	testVerification = "subimage_credential_verification.test"
	verifyRequests   = "POST credentials/{id}/verify"
)

func credentialVerificationCode(credential, arguments string) string {
	return credentialCode(credential) + `
resource "subimage_credential_verification" "test" {
  credential_id = subimage_credential.test.id
  change_id     = subimage_credential.test.change_id
  ` + arguments + `
}
`
}

func credentialVerificationAction(action plancheck.ResourceActionType) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(testVerification, action)}}
}

func TestCredentialVerificationWaitsUntilTheCredentialWorks(t *testing.T) {
	for name, prepare := range map[string]func(*credentialFake){
		"a role that takes a while":  func(f *credentialFake) { f.refusals = 4 },
		"a server error":             func(f *credentialFake) { f.brokenVerifications = 3 },
		"a verification that's slow": func(f *credentialFake) { f.refusals, f.pollsLeft = 1, 3 },
		"a sign-in that fails":       func(f *credentialFake) { f.refusals, f.signIns = 2, []int{503, 503} },
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			prepare(fake)
			credentialUnitTest(t, fake, resource.TestStep{
				Config: credentialVerificationCode(`type = "aws.scan_role"`, ""),
				Check:  fake.expect("verified", func(c *credentialFakeItem) any { return c.verified }, true),
			})
		})
	}
}

func TestCredentialVerificationFailsWithTheReason(t *testing.T) {
	for name, test := range map[string]struct {
		prepare func(*credentialFake)
		want    string
	}{
		"refused":       {func(f *credentialFake) { f.refusals = 1000 }, `within\s+300ms[\s\S]*The\s+role\s+can't\s+be\s+assumed\s+yet`},
		"unreachable":   {func(f *credentialFake) { f.unreachable = true }, `couldn't\s+reach\s+the\s+host[\s\S]*configuration`},
		"no permission": {func(f *credentialFake) { f.powerless = true }, `none\s+of\s+the\s+permissions`},
		"never ends":    {func(f *credentialFake) { f.pollsLeft = 1000 }, `still\s+verifying`},
		"odd answers":   {func(f *credentialFake) { f.odd = "POST credentials/{id}/verify" }, `without\s+the\s+expected\s+content`},
		"server errors": {func(f *credentialFake) { f.brokenVerifications = 1000 }, `Try\s+again\s+later`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			test.prepare(fake)
			code := credentialVerificationCode(`type = "aws.scan_role"`, `timeout = "300ms"`)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: code, ExpectError: regexp.MustCompile(test.want)},
				// The credential stays, and only the verification is left to do.
				resource.TestStep{
					PreConfig: fake.set(func() {
						fake.odd = ""
						fake.refusals, fake.unreachable, fake.powerless, fake.pollsLeft, fake.brokenVerifications = 0, false, false, 0, 0
						for _, credential := range fake.credentials {
							credential.polls = 0
						}
					}),
					Config: code,
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction(testCredential, plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction(testVerification, plancheck.ResourceActionCreate),
					}},
				},
			)
		})
	}
}

// The credential worked when it was made. If its host is down now, Subimage answers with
// that result, which says nothing about today.
func TestCredentialVerificationNeedsANewResult(t *testing.T) {
	for name, polls := range map[string]int{"at once": 0, "in the background": 1} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			const credential = `type = "aws.scan_role"`
			code := credentialVerificationCode(credential, `timeout = "300ms"`)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(credential)},
				resource.TestStep{
					PreConfig: fake.set(func() {
						fake.unreachable, fake.pollsLeft = true, polls
						// Only the first try in the background ends. The message still has its reason.
						fake.whileVerifying = func(*credentialFakeItem) { fake.pollsLeft = 1000 }
					}),
					Config: code, ExpectError: regexp.MustCompile(`couldn't\s+reach\s+the\s+host\s+this\s+time`),
				},
				resource.TestStep{
					PreConfig: fake.set(func() {
						if got := fake.requests[verifyRequests]; got < 2 {
							t.Errorf("the provider sent %d verifications, want it to try again after an old result", got)
						}
						fake.unreachable, fake.pollsLeft, fake.requests[verifyRequests] = false, 0, 0
						fake.credentials["cred_1"].polls = 0
					}),
					Config: code, Check: fake.expectRequests(verifyRequests, 1),
				},
			)
		})
	}
}

func TestCredentialVerificationRunsAgainAfterAChange(t *testing.T) {
	fake := newCredentialFake(t)
	credential := func(name, org, secret string, version int) string {
		return fmt.Sprintf("type = \"github.pat\"\nname = %q\nsettings = { selected_orgs = [%q] }\nsecret_wo = %q\nsecret_wo_version = %d", name, org, secret, version)
	}
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config: credentialVerificationCode(credential("One", "example", "first", 1), ""),
			Check:  fake.expectRequests(verifyRequests, 1),
		},
		resource.TestStep{
			Config:           credentialVerificationCode(credential("Two", "example", "first", 1), ""),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
			Check:            fake.expectRequests(verifyRequests, 1),
		},
		// To wait longer is no reason to verify again.
		resource.TestStep{
			Config:           credentialVerificationCode(credential("Two", "example", "first", 1), `timeout = "10m"`),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
			Check:            fake.expectRequests(verifyRequests, 1),
		},
		resource.TestStep{
			Config:           credentialVerificationCode(credential("Two", "other", "first", 1), ""),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
			Check:            fake.expectRequests(verifyRequests, 2),
		},
		resource.TestStep{
			Config:           credentialVerificationCode(credential("Two", "other", "second", 2), ""),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
			Check:            fake.expectRequests(verifyRequests, 3),
		},
		// A failed verification runs again in the next apply.
		resource.TestStep{
			PreConfig:   fake.set(func() { fake.refusals = 1000 }),
			Config:      credentialVerificationCode(credential("Two", "third", "second", 2), `timeout = "100ms"`),
			ExpectError: regexp.MustCompile("doesn't work"),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.refusals = 0; fake.requests[verifyRequests] = 0 }),
			Config:    credentialVerificationCode(credential("Two", "third", "second", 2), `timeout = "100ms"`),
			Check:     fake.expectRequests(verifyRequests, 1),
		},
	)
}

func TestCredentialVerificationNoticesThatTheCredentialStoppedWorking(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialVerificationCode(`type = "aws.scan_role"`, "")
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.polls = credentialVerifying, 1000 }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.verified = credentialRefused, false }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionCreate),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.verified = "suspended", false }),
			Config:    code, ExpectError: regexp.MustCompile(`is\s+suspended[\s\S]*Connect\s+the\s+credential\s+again`),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.verified = credentialActive, true }),
			Config:    code,
		},
		resource.TestStep{
			PreConfig: fake.set(func() { clear(fake.credentials) }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionCreate),
		},
	)
}

func TestCredentialVerificationStopsWhenTheSignInIsRefused(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals, fake.signIns = 1000, []int{401}
	credentialUnitTest(t, fake, resource.TestStep{
		Config:      credentialVerificationCode(`type = "aws.scan_role"`, ""),
		ExpectError: regexp.MustCompile(`Can't\s+verify\s+the\s+credential[\s\S]*can't\s+sign\s+in`),
	})
}

func TestCredentialVerificationNeverShowsWhatCanQuoteASecret(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals, fake.refusal = 1000, "Invalid token: example"
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialVerificationCode("type = \"github.pat\"\nsecret_wo = \"example\"", `timeout = "300ms"`),
		// The pattern has the whole text between two fixed parts, so nothing else is there.
		ExpectError: regexp.MustCompile(`last\s+answer\s+was:\s+Open\s+the\s+credential\s+in\s+Subimage\s+to\s+see\s+the\s+provider's\s+answer\.\s+Terraform\s+doesn't\s+show\s+it,\s+because\s+it\s+can\s+quote\s+a\s+secret\.\s+Fix\s+the\s+cause`),
	})
}

// The other resource stands in for a configuration that has an outpost.
func TestCredentialVerificationAfterAConfiguration(t *testing.T) {
	fake := newCredentialFake(t)
	fake.unreachable = true
	bind := fmt.Sprintf(`
resource "terraform_data" "configuration" {
  input = subimage_credential.test.id
  provisioner "local-exec" {
    command = "curl --fail --silent --request POST %s/bind/${self.input}"
  }
}
`, fake.URL)
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialVerificationCode("type = \"github.pat\"\nsecret_wo = \"example\"", "depends_on = [terraform_data.configuration]") + bind,
		Check: resource.ComposeTestCheckFunc(
			fake.expectRequests(verifyRequests, 1),
			resource.TestCheckResourceAttr(testCredential, "status", "unverified"),
		),
	})
}

func TestCredentialVerificationMistakes(t *testing.T) {
	newCredentialFake(t)
	credentialUnitTest(t, nil, resource.TestStep{
		Config: credentialVerificationCode(`type = "aws.scan_role"`, `timeout = "5"`), PlanOnly: true, ExpectError: regexp.MustCompile("Invalid timeout"),
	})
}

func TestCredentialVerificationInAnotherTenantOrVersion(t *testing.T) {
	fake := newCredentialFake(t)
	first := fake.URL
	other := newCredentialFake(t)
	code := func(endpoint string) string {
		return fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", endpoint) + `
resource "subimage_credential_verification" "test" {
  credential_id = "cred_1"
  change_id     = "example"
}
`
	}
	fake.add("aws.scan_role", nil, map[string]any{})
	credentialUnitTest(t, nil,
		resource.TestStep{Config: code(first)},
		resource.TestStep{Config: code(other.URL), ExpectError: regexp.MustCompile("belongs to another tenant")},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = true }),
			Config:    code(first), ExpectError: regexp.MustCompile("needs a newer version"),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = false }),
			Config:    code(first), ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
		},
	)
}
