package provider

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
)

const testVerification = "subimage_credential_verification.test"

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

// credentialVerifiedOf returns which verification was the last that succeeded. The first
// one is a part of the create.
func credentialVerifiedOf(credential *credentialFakeItem) any { return credential.verifiedAt }

func TestCredentialVerificationWaitsUntilTheCredentialWorks(t *testing.T) {
	for name, prepare := range map[string]func(*credentialFake){
		"a role that takes a while":       func(f *credentialFake) { f.refusals = 4 },
		"a host that can't be reached":    func(f *credentialFake) { f.unreachable = 4 },
		"a server error":                  func(f *credentialFake) { f.refusals, f.brokenVerifications = 1, 3 },
		"a verification that's slow":      func(f *credentialFake) { f.refusals, f.pollsLeft = 1, 3 },
		"a sign-in that fails for a time": func(f *credentialFake) { f.refusals, f.signIns = 2, []int{503, 503} },
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			prepare(fake)
			credentialUnitTest(t, fake, resource.TestStep{
				Config: credentialVerificationCode(credentialRole, `timeout = "15s"`),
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
		"unreachable":   {func(f *credentialFake) { f.unreachable = 1000 }, `couldn't\s+reach\s+the\s+host[\s\S]*configuration`},
		"no permission": {func(f *credentialFake) { f.powerless = true }, `none\s+of\s+the\s+permissions`},
		"never ends":    {func(f *credentialFake) { f.pollsLeft = 1000 }, `still\s+verifying`},
		"odd answers":   {func(f *credentialFake) { f.odd = "POST credentials/{id}/verify" }, `without\s+the\s+expected\s+content`},
		"server errors": {func(f *credentialFake) { f.brokenVerifications = 1000 }, `Try\s+again\s+later`},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			test.prepare(fake)
			credentialUnitTest(t, fake, resource.TestStep{
				Config:      credentialVerificationCode(credentialRole, `timeout = "300ms"`),
				ExpectError: regexp.MustCompile(test.want),
			})
		})
	}
}

// The credential worked when it was made. If its host is down now, Subimage answers with
// that result, which says nothing about today.
func TestCredentialVerificationDoesNotAcceptAnOldResult(t *testing.T) {
	for name, credential := range map[string]string{
		"a type that's verified at once": `
			type     = "aws.secrets_role"
			settings = { account_id = "123456789012" }`,
		"a type that's verified in the background": credentialRole,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialCode(credential)},
				resource.TestStep{
					PreConfig:   fake.set(func() { fake.unreachable = 1000 }),
					Config:      credentialVerificationCode(credential, `timeout = "300ms"`),
					ExpectError: regexp.MustCompile(`couldn't\s+reach\s+the\s+host\s+this\s+time`),
				},
			)
		})
	}
}

func TestCredentialVerificationTriesAgainAfterAnOldResult(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialRole)},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.unreachable = 1 }),
			Config:    credentialVerificationCode(credentialRole, ""),
			Check:     fake.expect("the last verification that succeeded", credentialVerifiedOf, 2),
		},
	)
}

// The first try ends, and the second one is still running when the time is up.
func TestCredentialVerificationThatRunsOutOfTimeHasTheLastReason(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialCode(credentialRole)},
		resource.TestStep{
			PreConfig: fake.set(func() {
				fake.refusals = 1000
				fake.whileVerifying = func(*credentialFakeItem) { fake.pollsLeft = 1000 }
			}),
			Config:      credentialVerificationCode(credentialRole, `timeout = "300ms"`),
			ExpectError: regexp.MustCompile(`The\s+role\s+can't\s+be\s+assumed\s+yet`),
		},
	)
}

// It runs again even if the credential works by then.
func TestCredentialVerificationThatFailedRunsAgainInTheNextApply(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals = 1000
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config:      credentialVerificationCode(credentialRole, `timeout = "100ms"`),
			ExpectError: regexp.MustCompile("doesn't work"),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { fake.refusals, c.status, c.verified = 0, credentialActive, true }),
			Config:    credentialVerificationCode(credentialRole, `timeout = "100ms"`),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(testCredential, plancheck.ResourceActionNoop),
				plancheck.ExpectResourceAction(testVerification, plancheck.ResourceActionCreate),
			}},
			Check: fake.expect("the last verification that succeeded", credentialVerifiedOf, 1),
		},
	)
}

func TestCredentialVerificationThatFailedAfterAChangeRunsAgainInTheNextApply(t *testing.T) {
	fake := newCredentialFake(t)
	changed := credentialVerificationCode(`
		type     = "aws.scan_role"
		settings = { account_ids = ["210987654321"] }`, `timeout = "100ms"`)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialVerificationCode(credentialRole, `timeout = "100ms"`)},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.refusals = 1000 }),
			Config:    changed, ExpectError: regexp.MustCompile("doesn't work"),
		},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { fake.refusals, c.status, c.verified = 0, credentialActive, true }),
			Config:    changed, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
			// The first two are from before the change.
			Check: fake.expect("the last verification that succeeded", credentialVerifiedOf, 3),
		},
	)
}

func TestCredentialVerificationRunsAgainAfterAChange(t *testing.T) {
	for name, changed := range map[string]string{
		"new settings": `
			type              = "github.pat"
			settings          = { selected_orgs = ["other"] }
			secret_wo         = "first"
			secret_wo_version = 1`,
		"a new secret": `
			type              = "github.pat"
			settings          = { selected_orgs = ["example"] }
			secret_wo         = "second"
			secret_wo_version = 2`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newCredentialFake(t)
			credentialUnitTest(t, fake,
				resource.TestStep{Config: credentialVerificationCode(`
					type              = "github.pat"
					settings          = { selected_orgs = ["example"] }
					secret_wo         = "first"
					secret_wo_version = 1`, "")},
				resource.TestStep{
					Config:           credentialVerificationCode(changed, ""),
					ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
					// The create, its verification, the change, and its verification.
					Check: fake.expect("the last verification that succeeded", credentialVerifiedOf, 4),
				},
			)
		})
	}
}

func TestCredentialVerificationDoesNotRunAgainForANewName(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialVerificationCode(credentialRole+`name = "One"`, "")},
		resource.TestStep{
			Config:           credentialVerificationCode(credentialRole+`name = "Two"`, ""),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCredentialVerificationDoesNotRunAgainForALongerTimeout(t *testing.T) {
	fake := newCredentialFake(t)
	credentialUnitTest(t, fake,
		resource.TestStep{Config: credentialVerificationCode(credentialRole, "")},
		resource.TestStep{
			Config:           credentialVerificationCode(credentialRole, `timeout = "10m"`),
			ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionUpdate),
			Check:            fake.expect("the last verification that succeeded", credentialVerifiedOf, 2),
		},
	)
}

func TestCredentialVerificationRunsAgainWhenTheCredentialStoppedWorking(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialVerificationCode(credentialRole, "")
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.verified = credentialRefused, false }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionCreate),
			Check: fake.expect("the last verification that succeeded", credentialVerifiedOf, 3),
		},
	)
}

// Subimage verifies each credential again from time to time.
func TestCredentialVerificationStaysWhileSubimageVerifiesAgain(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialVerificationCode(credentialRole, "")
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.polls = credentialVerifying, 1000 }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
		},
	)
}

func TestCredentialVerificationOfASuspendedCredentialSaysToConnectItAgain(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialVerificationCode(credentialRole, "")
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.change(func(c *credentialFakeItem) { c.status, c.verified = "suspended", false }),
			Config:    code, ExpectError: regexp.MustCompile(`is\s+suspended[\s\S]*Connect\s+the\s+credential\s+again`),
		},
	)
}

func TestCredentialVerificationOfADeletedCredentialRunsAgainForTheNewOne(t *testing.T) {
	fake := newCredentialFake(t)
	code := credentialVerificationCode(credentialRole, "")
	credentialUnitTest(t, fake,
		resource.TestStep{Config: code},
		resource.TestStep{
			PreConfig: fake.set(func() { clear(fake.credentials) }),
			Config:    code, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionCreate),
			Check: fake.expect("the last verification that succeeded", credentialVerifiedOf, 4),
		},
	)
}

func TestCredentialVerificationStopsWhenTheSignInIsRefused(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals, fake.signIns = 1000, []int{401, 401, 401}
	credentialUnitTest(t, fake,
		resource.TestStep{
			Config:      credentialVerificationCode(credentialRole, ""),
			ExpectError: regexp.MustCompile(`Can't\s+verify\s+the\s+credential[\s\S]*can't\s+sign\s+in`),
		},
		// Without this, the test couldn't delete the credential.
		resource.TestStep{PreConfig: fake.set(func() { fake.signIns = nil }), Config: credentialCode(credentialRole)},
	)
}

func TestCredentialVerificationNeverShowsWhatCanQuoteASecret(t *testing.T) {
	fake := newCredentialFake(t)
	fake.refusals, fake.refusal = 1000, "Invalid token: example"
	credentialUnitTest(t, fake, resource.TestStep{
		Config: credentialVerificationCode(credentialWithSecret, `timeout = "300ms"`),
		// The pattern has the whole text between two fixed parts, so nothing else is there.
		ExpectError: regexp.MustCompile(`last\s+answer\s+was:\s+Open\s+the\s+credential\s+in\s+Subimage\s+to\s+see\s+the\s+provider's\s+answer\.\s+Terraform\s+doesn't\s+show\s+it,\s+because\s+it\s+can\s+quote\s+a\s+secret\.\s+Fix\s+the\s+cause`),
	})
}

func TestCredentialVerificationWithAnInvalidTimeoutIsFoundInThePlan(t *testing.T) {
	for _, timeout := range []string{"5", "0s"} {
		t.Run(timeout, func(t *testing.T) {
			newCredentialFake(t)
			credentialUnitTest(t, nil, resource.TestStep{
				Config:   credentialVerificationCode(credentialRole, fmt.Sprintf("timeout = %q", timeout)),
				PlanOnly: true, ExpectError: regexp.MustCompile("Invalid timeout"),
			})
		})
	}
}

// credentialVerificationAlone is for a credential that isn't in the code.
const credentialVerificationAlone = `
resource "subimage_credential_verification" "test" {
  credential_id = "cred_1"
  change_id     = "example"
}
`

func TestCredentialVerificationOfAnotherTenantIsRefused(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "Example", map[string]any{"account_ids": []any{"123456789012"}})
	first := fmt.Sprintf("provider \"subimage\" {\n  endpoint = %q\n}\n", fake.URL)
	newCredentialFake(t)
	credentialUnitTest(t, nil,
		resource.TestStep{Config: first + credentialVerificationAlone},
		// The SUBIMAGE_ variables have the address of the other tenant.
		resource.TestStep{Config: credentialVerificationAlone, ExpectError: regexp.MustCompile("belongs to another tenant")},
		// The state still belongs to the first tenant.
		resource.TestStep{Config: first + credentialVerificationAlone, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop)},
	)
}

func TestCredentialVerificationIsNotForgottenWhenSubimageIsAnOldVersion(t *testing.T) {
	fake := newCredentialFake(t)
	fake.add("aws.scan_role", "Example", map[string]any{"account_ids": []any{"123456789012"}})
	credentialUnitTest(t, nil,
		resource.TestStep{Config: credentialVerificationAlone},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = true }),
			Config:    credentialVerificationAlone, ExpectError: regexp.MustCompile(`doesn't\s+have\s+/api/credentials`),
		},
		resource.TestStep{
			PreConfig: fake.set(func() { fake.old = false }),
			Config:    credentialVerificationAlone, ConfigPlanChecks: credentialVerificationAction(plancheck.ResourceActionNoop),
		},
	)
}
