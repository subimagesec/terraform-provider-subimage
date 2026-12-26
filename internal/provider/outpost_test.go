package provider

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	framework "github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const (
	testIdentity = "subimage_outpost_identity.test"
	testOutpost  = "subimage_outpost.test"
	testIssuer   = "https://oidc.example.com/id/prod"
)

var outpostFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"subimage": providerserver.NewProtocol6WithError(New("test")()),
}

func outpostSteps(t *testing.T, steps ...resource.TestStep) {
	t.Helper()
	resource.UnitTest(t, resource.TestCase{ProtoV6ProviderFactories: outpostFactories, Steps: steps})
}

func (f *outpostAPI) config(blocks ...string) string {
	return fmt.Sprintf("provider \"subimage\" {\n  endpoint      = %q\n  client_id     = \"id\"\n  client_secret = \"secret\"\n}\n", f.URL) + strings.Join(blocks, "\n")
}

func identityBlock(name, issuer string, more ...string) string {
	return fmt.Sprintf("resource \"subimage_outpost_identity\" \"test\" {\n  name   = %q\n  issuer = %q\n%s\n}\n", name, issuer, strings.Join(more, "\n"))
}

// outpostBlock takes expressions, so that the hostname can come from the identity.
func outpostBlock(hostname, target string, more ...string) string {
	return fmt.Sprintf("resource \"subimage_outpost\" \"test\" {\n  hostname = %s\n  target   = %s\n%s\n}\n", hostname, target, strings.Join(more, "\n"))
}

func clusterTarget(name string) string {
	return fmt.Sprintf(`{ kind = "self_managed_cluster", name = %q }`, name)
}

const createFirst = "  lifecycle {\n    create_before_destroy = true\n  }"

func expectActions(actions map[string]plancheck.ResourceActionType) resource.ConfigPlanChecks {
	var checks []plancheck.PlanCheck
	for address, action := range actions {
		checks = append(checks, plancheck.ExpectResourceAction(address, action))
	}
	return resource.ConfigPlanChecks{PreApply: checks}
}

// says matches an error whatever the line breaks that Terraform puts in it.
func says(text string) *regexp.Regexp {
	return regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(text), " ", `[\s│]+`))
}

func TestOutpostIdentityLifecycle(t *testing.T) {
	fake := newOutpostAPI(t)
	var firstID string
	outpostSteps(t,
		resource.TestStep{
			Config: fake.config(identityBlock("prod", testIssuer)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(testIdentity, tfjsonpath.New("outpost_hostname"), knownvalue.StringExact("example-prod-outpost")),
			}},
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("tenant"), knownvalue.StringExact(fake.URL)),
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("subject"), knownvalue.StringExact("system:serviceaccount:subimage-outpost:subimage-outpost")),
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("audience"), knownvalue.StringRegexp(regexp.MustCompile(`^api\.tailscale\.com/item-`))),
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("tag"), knownvalue.StringExact("tag:example-prod-outpost")),
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("outpost_tenant_id"), knownvalue.StringExact("example")),
				statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("outpost_hostname"), knownvalue.StringExact("example-prod-outpost")),
			},
			Check: resource.TestCheckResourceAttrWith(testIdentity, "id", func(id string) error { firstID = id; return nil }),
		},
		resource.TestStep{ResourceName: testIdentity, ImportState: true, ImportStateVerify: true},
		resource.TestStep{
			Config:           fake.config(identityBlock("prod", testIssuer, `  subject = "system:serviceaccount:other:outpost"`)),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{testIdentity: plancheck.ResourceActionDestroyBeforeCreate}),
			Check: resource.TestCheckResourceAttrWith(testIdentity, "id", func(id string) error {
				if id == firstID {
					return fmt.Errorf("the identity kept its ID %s, so it wasn't replaced", id)
				}
				return nil
			}),
		},
		resource.TestStep{
			PreConfig:        fake.change(func() { clear(fake.identities) }),
			Config:           fake.config(identityBlock("prod", testIssuer, `  subject = "system:serviceaccount:other:outpost"`)),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{testIdentity: plancheck.ResourceActionCreate}),
		},
	)
	if len(fake.identities) != 0 {
		t.Errorf("%d identities are left after the destroy", len(fake.identities))
	}
}

// Subimage saves the issuer without the slash that the configuration has.
func TestOutpostIdentityIssuerSpelling(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.identities["existing"] = outpostJSON{
		"id": "existing", "name": "prod", "issuer": testIssuer, "subject": defaultOutpostSubject,
		"audience": "api.tailscale.com/existing", "tag": "tag:example-prod-outpost", "created_at": "2026-01-01T00:00:00Z",
	}
	outpostSteps(t,
		resource.TestStep{
			Config:       fake.config(identityBlock("prod", testIssuer+"/")),
			ResourceName: testIdentity, ImportState: true, ImportStateId: "existing", ImportStatePersist: true,
		},
		resource.TestStep{
			Config:           fake.config(identityBlock("prod", testIssuer+"/")),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{testIdentity: plancheck.ResourceActionUpdate}),
			Check:            resource.TestCheckResourceAttr(testIdentity, "id", "existing"),
		},
		// A new identity gets the same spelling back.
		resource.TestStep{Config: fake.config(identityBlock("staging", testIssuer+"/"))},
		// So does one from a file that ends in a new line, which Subimage strips.
		resource.TestStep{Config: fake.config(identityBlock("file", testIssuer+"\n"))},
	)
}

func TestOutpostIssuerCheck(t *testing.T) {
	long := "https://oidc.example.com/" + strings.Repeat("a", 475)
	for issuer, want := range map[string]bool{
		testIssuer:                              true,
		testIssuer + "/":                        true,
		testIssuer + "\n":                       true, // from a file
		"HTTPS://OIDC.example.com:8443/id":      true,
		"https://1password.example.com":         true,
		long:                                    true,
		long + "a":                              false,
		"":                                      false,
		"oidc.example.com":                      false,
		"http://oidc.example.com":               false,
		"https://":                              false,
		"https://user:hunter2@oidc.example.com": false,
		"https://user@oidc.example.com":         false,
		"https://oidc.example.com?key=hunter2":  false,
		"https://oidc.example.com/id?":          false,
		"https://oidc.example.com/id#hunter2":   false,
		"https://oidc.example.com/*":            false,
		"https://oidc.example.com:99999":        false,
		"https://127.0.0.1":                     false,
		"https://127.1":                         false,
		"https://0x7f.1":                        false,
		"https://2130706433":                    false,
		"https://[2001:db8::1]/id":              false,
	} {
		var response validator.StringResponse
		outpostIssuerCheck.ValidateString(t.Context(), validator.StringRequest{Path: path.Root("issuer"), ConfigValue: types.StringValue(issuer)}, &response)
		if accepted := !response.Diagnostics.HasError(); accepted != want {
			t.Errorf("accepted %q = %t, want %t", issuer, accepted, want)
		}
		if text := fmt.Sprint(response.Diagnostics); strings.Contains(text, "hunter2") {
			t.Errorf("the message has the issuer in it: %s", text)
		}
	}
}

// Terraform deletes an identity before it creates the replacement, so the plan has to
// refuse what the create would.
func TestOutpostIdentitySurvivesABadIssuer(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer))},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", "http://oidc.example.com/id/prod")),
			ExpectError: says("must be an https:// address with a host name"),
		},
		resource.TestStep{
			Config:           fake.config(identityBlock("prod", testIssuer)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
		},
	)
	if fake.creates != 1 {
		t.Errorf("made %d identities, want the first one to survive", fake.creates)
	}
}

func TestOutpostIdentityRefusals(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{
			Config:      fake.config(identityBlock("Prod", testIssuer)),
			ExpectError: says("must have 1 to 40 lowercase letters, digits, and hyphens"),
		},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", testIssuer, `  subject = "system:serviceaccount:*"`)),
			ExpectError: says("without spaces or wildcards"),
		},
		resource.TestStep{
			PreConfig:   fake.change(func() { fake.issuerDown = true }),
			Config:      fake.config(identityBlock("prod", testIssuer)),
			ExpectError: says("The issuer of a new cluster can take a few minutes to answer, so wait, and then apply again."),
		},
		resource.TestStep{
			PreConfig: fake.change(func() { fake.issuerDown = false }),
			Config:    fake.config(identityBlock("prod", testIssuer)),
		},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", "https://oidc.example.com/id/other", createFirst)),
			ExpectError: says("remove create_before_destroy"),
		},
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer))},
	)
}

func TestOutpostLostAnswers(t *testing.T) {
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.loseAnswer = true
			outpostSteps(t, resource.TestStep{Config: fake.config(blocks)})
			if fake.loseAnswer || fake.creates != 1 {
				t.Errorf("made %d items, want 1 after a lost answer", fake.creates)
			}
		})
	}
}

func TestOutpostCreateThatMayHaveWorked(t *testing.T) {
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.failCreate = true
			outpostSteps(t, resource.TestStep{Config: fake.config(blocks), ExpectError: says("Subimage may have created it anyway. Look for its")})
		})
	}
}

func TestOutpostTargets(t *testing.T) {
	for name, target := range map[string]string{
		"server":               `{ kind = "server", url = "https://jamf.example.com:8443" }`,
		"server without a URL": `{ kind = "server" }`,
		"self-managed cluster": clusterTarget("prod"),
		"EKS cluster":          `{ kind = "eks_cluster", arn = "arn:aws-us-gov:eks:us-gov-west-1:123456789012:cluster/prod" }`,
		"GKE cluster":          `{ kind = "gke_cluster", resource_name = "projects/example/locations/us-central1/clusters/prod" }`,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			config := fake.config(outpostBlock(`"example-prod-outpost"`, target))
			outpostSteps(t,
				resource.TestStep{Config: config},
				resource.TestStep{ResourceName: testOutpost, ImportState: true, ImportStateVerify: true},
			)
		})
	}
}

func TestOutpostValidation(t *testing.T) {
	fake := newOutpostAPI(t)
	for _, test := range []struct{ hostname, target, want string }{
		{"example.tail1234.ts.net", clusterTarget("prod"), "without the .ts.net domain"},
		{"-example", clusterTarget("prod"), "must be a machine name"},
		{"example", `{ kind = "vm" }`, "must be server, self_managed_cluster, eks_cluster, or gke_cluster"},
		{"example", `{ kind = "eks_cluster" }`, "A target of the kind eks_cluster needs arn."},
		{"example", `{ kind = "server", name = "prod" }`, "name is only for a target of the kind self_managed_cluster."},
		{"example", `{ kind = "server", url = "https://user:hunter2@jamf.example.com" }`, "must have only a scheme, a host, and an optional port"},
		{"example", `{ kind = "server", url = "https://jamf.example.com/" }`, "must have only a scheme, a host, and an optional port"},
		{"example", clusterTarget("arn:prod"), "letters, digits, dots, underscores, and hyphens"},
		{"example", `{ kind = "eks_cluster", arn = "arn:aws:ecs:us-east-1:123456789012:cluster/prod" }`, "must be the ARN of an EKS cluster"},
		{"example", `{ kind = "gke_cluster", resource_name = "projects/123/locations/us-central1/clusters/prod" }`, "must be the resource name of a GKE cluster"},
	} {
		outpostSteps(t, resource.TestStep{
			Config: fake.config(outpostBlock(fmt.Sprintf("%q", test.hostname), test.target)), PlanOnly: true, ExpectError: says(test.want),
		})
	}
}

// A value that Terraform doesn't know yet can still turn out to be null.
func TestOutpostTargetNotKnownYet(t *testing.T) {
	config := func(fake *outpostAPI, flag string) string {
		return fake.config("resource \"terraform_data\" \"flag\" {\n  input = \""+flag+"\"\n}\n",
			outpostBlock(`"example-prod-outpost"`, `{ kind = "server", url = "https://jamf.example.com", name = terraform_data.flag.output == "cluster" ? "prod" : null }`))
	}
	t.Run("turns out to be null", func(t *testing.T) {
		fake := newOutpostAPI(t)
		outpostSteps(t, resource.TestStep{Config: config(fake, "server"), Check: resource.TestCheckNoResourceAttr(testOutpost, "target.name")})
	})
	t.Run("turns out to be wrong", func(t *testing.T) {
		fake := newOutpostAPI(t)
		outpostSteps(t, resource.TestStep{Config: config(fake, "cluster"), ExpectError: says("name is only for a target of the kind self_managed_cluster.")})
		if fake.creates != 0 {
			t.Errorf("made %d outposts from a wrong target", fake.creates)
		}
	})
}

// Terraform learns only during the apply that the server becomes a cluster.
func TestOutpostKindNotKnownYet(t *testing.T) {
	fake := newOutpostAPI(t)
	config := func(kind string) string {
		return fake.config("resource \"terraform_data\" \"kind\" {\n  input = \""+kind+"\"\n}\n",
			outpostBlock(`"example-prod-outpost"`, `{ kind = terraform_data.kind.output, name = terraform_data.kind.output == "server" ? null : "prod" }`))
	}
	outpostSteps(t,
		resource.TestStep{Config: config("server")},
		resource.TestStep{
			Config: config("self_managed_cluster"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectUnknownValue(testOutpost, tfjsonpath.New("target").AtMapKey("url")),
			}},
			Check: func(*terraform.State) error {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				_, outpost := fake.only(t, fake.outposts)
				if target := outpost["target"].(outpostJSON); target["kind"] != "self_managed_cluster" || target["name"] != "prod" {
					return fmt.Errorf("the target is %v, want the cluster prod", target)
				}
				return nil
			},
		},
	)
}

// Somebody changes the address between Terraform's plan and its change to the hostname.
func TestOutpostRenameKeepsAChangedTarget(t *testing.T) {
	const old, changed = "https://old.example.com", "https://new.example.com"
	for name, test := range map[string]struct {
		target string
		drifts bool
	}{
		"address in the configuration": {fmt.Sprintf(`{ kind = "server", url = %q }`, old), true},
		"address from Subimage":        {`{ kind = "server" }`, false},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			setAddress := func(address string) func() {
				return func() {
					_, outpost := fake.only(t, fake.outposts)
					outpost["target"].(outpostJSON)["url"] = address
				}
			}
			address := func(want string) resource.TestCheckFunc {
				return func(*terraform.State) error {
					fake.mu.Lock()
					defer fake.mu.Unlock()
					_, outpost := fake.only(t, fake.outposts)
					if got := outpost["target"].(outpostJSON)["url"]; got != want {
						return fmt.Errorf("the address is %v, want %s", got, want)
					}
					return nil
				}
			}
			outpostSteps(t,
				resource.TestStep{Config: fake.config(outpostBlock(`"one"`, test.target))},
				resource.TestStep{PreConfig: fake.change(setAddress(old)), RefreshState: true},
				resource.TestStep{
					PreConfig: fake.change(func() { fake.beforeUpdate = setAddress(changed) }),
					Config:    fake.config(outpostBlock(`"two"`, test.target)), Check: address(changed),
					ExpectNonEmptyPlan: test.drifts,
				},
			)
		})
	}
}

// Subimage fills in the address of a server when a configuration starts to use the
// outpost. That isn't a change to undo.
func TestOutpostServerAddressFromSubimage(t *testing.T) {
	fake := newOutpostAPI(t)
	hostname := func(name string) string {
		return fake.config(outpostBlock(fmt.Sprintf("%q", name), `{ kind = "server" }`))
	}
	fill := func() {
		id, outpost := fake.only(t, fake.outposts)
		outpost["target"].(outpostJSON)["url"] = "https://jamf.example.com"
		fake.usedBy[id] = "configuration-1"
	}
	address := func(want string) resource.TestCheckFunc {
		return resource.TestCheckResourceAttr(testOutpost, "target.url", want)
	}
	outpostSteps(t,
		resource.TestStep{Config: hostname("one"), Check: resource.TestCheckNoResourceAttr(testOutpost, "target.url")},
		resource.TestStep{PreConfig: fake.change(fill), Config: hostname("one"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
		resource.TestStep{ResourceName: testOutpost, ImportState: true, ImportStateVerify: true},
		resource.TestStep{
			Config: hostname("two"), Check: address("https://jamf.example.com"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(testOutpost, tfjsonpath.New("target").AtMapKey("url"), knownvalue.StringExact("https://jamf.example.com")),
			}},
		},
		resource.TestStep{
			PreConfig: fake.change(func() { clear(fake.usedBy) }),
			Config:    fake.config(outpostBlock(`"two"`, clusterTarget("prod"))),
			Check:     resource.TestCheckNoResourceAttr(testOutpost, "target.url"),
		},
		// The address arrives between the plan and the apply.
		resource.TestStep{Config: hostname("three")},
		resource.TestStep{
			PreConfig: fake.change(func() { fake.beforeUpdate = fill }),
			Config:    hostname("four"), Check: address("https://jamf.example.com"),
		},
		resource.TestStep{PreConfig: fake.change(func() { clear(fake.usedBy) }), Config: hostname("four")},
	)
}

func TestOutpostChangesInPlace(t *testing.T) {
	fake := newOutpostAPI(t)
	update := expectActions(map[string]plancheck.ResourceActionType{testOutpost: plancheck.ResourceActionUpdate})
	config := func(hostname, cluster string) string {
		return fake.config(outpostBlock(fmt.Sprintf("%q", hostname), clusterTarget(cluster)))
	}
	outpostSteps(t,
		resource.TestStep{Config: config("one", "prod")},
		resource.TestStep{Config: config("two", "staging"), ConfigPlanChecks: update},
		// Somebody else changed the outpost.
		resource.TestStep{
			PreConfig: fake.change(func() {
				_, outpost := fake.only(t, fake.outposts)
				outpost["hostname"] = "three"
			}),
			Config: config("two", "staging"), ConfigPlanChecks: update,
		},
		// An outpost from before Subimage recorded targets takes one even while it's in use.
		resource.TestStep{
			PreConfig: fake.change(func() {
				id, outpost := fake.only(t, fake.outposts)
				outpost["target"] = nil
				fake.usedBy[id] = "configuration-1"
			}),
			Config: config("two", "staging"), ConfigPlanChecks: update,
		},
		// Somebody else deleted it.
		resource.TestStep{
			PreConfig:        fake.change(func() { clear(fake.outposts); clear(fake.usedBy) }),
			Config:           config("two", "staging"),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{testOutpost: plancheck.ResourceActionCreate}),
		},
	)
}

// The new name goes from the identity to the outpost in one apply, even while a
// configuration uses the outpost.
func TestOutpostRenameWithIdentity(t *testing.T) {
	fake := newOutpostAPI(t)
	outpost := outpostBlock(testIdentity+".outpost_hostname", clusterTarget("prod"))
	inUse := fake.change(func() {
		id, _ := fake.only(t, fake.outposts)
		fake.usedBy[id] = "configuration-1"
	})
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer), outpost)},
		// A new issuer keeps the name, so the outpost doesn't change.
		resource.TestStep{
			PreConfig: inUse,
			Config:    fake.config(identityBlock("prod", "https://oidc.example.com/id/other"), outpost),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{
				testIdentity: plancheck.ResourceActionDestroyBeforeCreate, testOutpost: plancheck.ResourceActionNoop,
			}),
		},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", "https://oidc.example.com/id/other"), outpostBlock(`"example-east-outpost"`, clusterTarget("prod"))),
			ExpectError: says("If Terraform manages the identity, change its name there"),
		},
		resource.TestStep{
			Config: fake.config(identityBlock("east", "https://oidc.example.com/id/other"), outpost),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{
				testIdentity: plancheck.ResourceActionDestroyBeforeCreate, testOutpost: plancheck.ResourceActionUpdate,
			}),
			Check: resource.TestCheckResourceAttr(testOutpost, "hostname", "example-east-outpost"),
		},
		resource.TestStep{
			PreConfig: fake.change(func() { clear(fake.usedBy) }),
			Config:    fake.config(identityBlock("east", "https://oidc.example.com/id/other"), outpost),
		},
	)
	if len(fake.outposts)+len(fake.identities) != 0 {
		t.Errorf("%d outposts and %d identities are left after the destroy", len(fake.outposts), len(fake.identities))
	}
}

func TestOutpostInUseIsReplacedInTwoApplies(t *testing.T) {
	fake := newOutpostAPI(t)
	config := func(cluster string, more ...string) string {
		return fake.config(identityBlock("prod", testIssuer), outpostBlock(testIdentity+".outpost_hostname", clusterTarget(cluster), more...))
	}
	var firstOutpost, firstIdentity string
	outpostSteps(t,
		resource.TestStep{Config: config("prod")},
		resource.TestStep{
			PreConfig: fake.change(func() {
				firstOutpost, _ = fake.only(t, fake.outposts)
				firstIdentity, _ = fake.only(t, fake.identities)
				fake.usedBy[firstOutpost] = "configuration-1"
			}),
			Config: config("staging"), ExpectError: says("so this takes two applies. First, remove the outpost from the configuration, and apply."),
		},
		resource.TestStep{
			Config: config("prod"), Taint: []string{testOutpost},
			ExpectError: says("remove it from configuration-1 first (HTTP 409, outpost_in_use)"),
		},
		resource.TestStep{
			Config: config("prod", createFirst), Taint: []string{testOutpost},
			ExpectError: says("If Terraform is replacing this outpost, remove create_before_destroy."),
		},
		// The first apply took the outpost out of the configuration. The second one
		// replaces it, and the identity stays.
		resource.TestStep{
			PreConfig: fake.change(func() {
				if fake.outposts[firstOutpost] == nil || fake.identities[firstIdentity] == nil {
					t.Error("a refused replacement deleted the outpost or its identity")
				}
				clear(fake.usedBy)
			}),
			Config: config("prod"), Taint: []string{testOutpost},
			ConfigPlanChecks: replaceOutpost,
			Check: fake.has(func() error {
				if fake.outposts[firstOutpost] != nil || fake.identities[firstIdentity] == nil || len(fake.outposts) != 1 || len(fake.identities) != 1 {
					return fmt.Errorf("the tenant has the outposts %v and the identities %v, want a new outpost and the first identity", fake.outposts, fake.identities)
				}
				return nil
			}),
		},
	)
}

var replaceOutpost = expectActions(map[string]plancheck.ResourceActionType{
	testIdentity: plancheck.ResourceActionNoop, testOutpost: plancheck.ResourceActionDestroyBeforeCreate,
})

// An older version of Subimage deletes the identity too, so one more apply creates it again.
func TestOutpostReplacedOnAnOlderTenant(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.ignoresKeep = true
	config := fake.config(identityBlock("prod", testIssuer), outpostBlock(testIdentity+".outpost_hostname", clusterTarget("prod")))
	outpostSteps(t,
		resource.TestStep{Config: config},
		resource.TestStep{Config: config, Taint: []string{testOutpost}, ConfigPlanChecks: replaceOutpost, ExpectNonEmptyPlan: true},
		resource.TestStep{
			Config: config,
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{
				testIdentity: plancheck.ResourceActionCreate, testOutpost: plancheck.ResourceActionNoop,
			}),
			Check: fake.has(func() error {
				if len(fake.outposts) != 1 || len(fake.identities) != 1 {
					return fmt.Errorf("the tenant has the outposts %v and the identities %v, want one of each", fake.outposts, fake.identities)
				}
				return nil
			}),
		},
	)
}

func TestOutpostDestroyedWithIdentity(t *testing.T) {
	for name, older := range map[string]bool{"tenant": false, "older tenant": true} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.ignoresKeep = older
			config := fake.config(identityBlock("prod", testIssuer), outpostBlock(testIdentity+".outpost_hostname", clusterTarget("prod")))
			outpostSteps(t,
				resource.TestStep{Config: config},
				resource.TestStep{Config: config, Destroy: true},
			)
			if len(fake.outposts) != 0 || len(fake.identities) != 0 {
				t.Errorf("the destroy left the outposts %v and the identities %v", fake.outposts, fake.identities)
			}
		})
	}
}

// Terraform's test framework doesn't show warnings, so this calls the delete itself.
func TestOutpostDeleteAndItsIdentity(t *testing.T) {
	const gone, unclear = "The outpost's identity is gone too", "Can't tell whether the outpost's identity still exists"
	hide := func(fake *outpostAPI) { fake.accepted = "GET /api/outposts/identities" }
	for name, test := range map[string]struct {
		hostname string
		prepare  func(*outpostAPI)
		want     string
		kept     bool
	}{
		"kept":                         {prepare: func(*outpostAPI) {}, kept: true},
		"older tenant":                 {prepare: func(f *outpostAPI) { f.ignoresKeep = true }, want: gone},
		"older tenant, lost answer":    {prepare: func(f *outpostAPI) { f.ignoresKeep, f.loseAnswer = true, true }, want: gone},
		"lost answer":                  {prepare: func(f *outpostAPI) { f.loseAnswer = true }, kept: true},
		"no identity":                  {hostname: "example-staging-outpost", prepare: func(f *outpostAPI) { f.ignoresKeep = true }, kept: true},
		"unreadable before and after":  {prepare: hide, want: unclear, kept: true},
		"unreadable after":             {prepare: func(f *outpostAPI) { f.afterDelete = func() { hide(f) } }, want: unclear, kept: true},
		"unreadable before":            {prepare: func(f *outpostAPI) { hide(f); f.afterDelete = func() { f.accepted = "" } }, kept: true},
		"unreadable before, then gone": {prepare: func(f *outpostAPI) { hide(f); f.ignoresKeep = true; f.afterDelete = func() { f.accepted = "" } }, want: unclear},
		"replaced by somebody": {prepare: func(f *outpostAPI) {
			f.ignoresKeep = true
			f.afterDelete = func() { f.identities["two"] = testIdentityItem("two") }
		}, want: gone},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.identities["one"] = testIdentityItem("one")
			hostname := test.hostname
			if hostname == "" {
				hostname = "example-prod-outpost"
			}
			fake.outposts["outpost"] = outpostJSON{"outpost_id": "outpost", "hostname": hostname}
			test.prepare(fake)

			outpost := &outpostResource{outpostTenant{fake.tenant(t)}}
			var definition framework.SchemaResponse
			outpost.Schema(t.Context(), framework.SchemaRequest{}, &definition)
			state := tfsdk.State{Schema: definition.Schema, Raw: tftypes.NewValue(definition.Schema.Type().TerraformType(t.Context()), nil)}
			target, _ := decodeTarget(api.OutpostResponse{})
			if problems := state.Set(t.Context(), outpostModel{
				Tenant: types.StringValue(fake.URL), ID: types.StringValue("outpost"), Hostname: types.StringValue(hostname), Target: target,
			}); problems.HasError() {
				t.Fatal(problems)
			}
			var deleted framework.DeleteResponse
			outpost.Delete(t.Context(), framework.DeleteRequest{State: state}, &deleted)

			var got []string
			for _, problem := range deleted.Diagnostics {
				got = append(got, problem.Summary())
			}
			if deleted.Diagnostics.HasError() || strings.Join(got, ", ") != test.want {
				t.Errorf("the delete says %v, want %q", deleted.Diagnostics, test.want)
			}
			if len(fake.outposts) != 0 {
				t.Error("the outpost still exists")
			}
			if kept := fake.identities["one"] != nil; kept != test.kept {
				t.Errorf("the identity exists: %t, want %t", kept, test.kept)
			}
		})
	}
}

func testIdentityItem(id string) outpostJSON {
	return outpostJSON{
		"id": id, "name": "prod", "issuer": testIssuer, "subject": defaultOutpostSubject,
		"audience": "api.tailscale.com/" + id, "tag": "tag:example-prod-outpost", "created_at": "2026-01-01T00:00:00Z",
	}
}

func TestOutpostTaken(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.outposts["other"] = outpostJSON{
		"outpost_id": "other", "hostname": "example-prod-outpost", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
		"target": outpostJSON{"kind": "self_managed_cluster", "name": "prod"},
	}
	outpostSteps(t,
		resource.TestStep{
			Config:      fake.config(outpostBlock(`"example-prod-outpost"`, clusterTarget("staging"))),
			ExpectError: says("Import the outpost that has this hostname, or choose another hostname."),
		},
		resource.TestStep{
			Config:      fake.config(outpostBlock(`"example-two-outpost"`, clusterTarget("prod"))),
			ExpectError: says("A cluster can have only one outpost. Import the outpost that it has"),
		},
	)
}

func TestOutpostOfAnotherTenantIsLeftAlone(t *testing.T) {
	first, second := newOutpostAPI(t), newOutpostAPI(t)
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			outpostSteps(t,
				resource.TestStep{Config: first.config(blocks)},
				resource.TestStep{Config: second.config(blocks), ExpectError: says("The state belongs to another tenant")},
				resource.TestStep{Config: first.config(blocks), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}},
			)
			if second.creates != 0 {
				t.Errorf("made %d items in the other tenant", second.creates)
			}
		})
	}
}

func TestOutpostIsKeptWhenItCannotBeRead(t *testing.T) {
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			tooOld := says("Your tenant needs a newer version of Subimage")
			outpostSteps(t,
				resource.TestStep{PreConfig: fake.change(func() { fake.old = true }), Config: fake.config(blocks), ExpectError: tooOld},
				resource.TestStep{PreConfig: fake.change(func() { fake.old = false }), Config: fake.config(blocks)},
				// Neither a missing path nor a failure may look like a deleted item.
				resource.TestStep{PreConfig: fake.change(func() { fake.old = true }), RefreshState: true, ExpectError: tooOld},
				resource.TestStep{PreConfig: fake.change(func() { fake.old, fake.broken = false, true }), RefreshState: true, ExpectError: says("internal_error")},
				resource.TestStep{
					PreConfig: fake.change(func() { fake.broken = false }), Config: fake.config(blocks),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				},
			)
		})
	}
}

func TestOutpostUnknownAnswer(t *testing.T) {
	fake := newOutpostAPI(t)
	config := func(cluster string) string {
		return fake.config(identityBlock("prod", testIssuer), outpostBlock(testIdentity+".outpost_hostname", clusterTarget(cluster)))
	}
	unknown := says("this version of the provider doesn't know")
	accept := func(path string) func() {
		return fake.change(func() {
			fake.accepted = path
			if strings.HasPrefix(path, "POST ") {
				clear(fake.identities)
				clear(fake.outposts)
			}
		})
	}
	outpostSteps(t,
		resource.TestStep{PreConfig: accept("GET /api/configurations/outposts/setup"), Config: config("prod"), ExpectError: unknown},
		resource.TestStep{PreConfig: accept("POST /api/outposts/identities"), Config: config("prod"), ExpectError: unknown},
		resource.TestStep{PreConfig: accept("POST /api/configurations/outposts"), Config: config("prod"), ExpectError: unknown},
		resource.TestStep{PreConfig: fake.change(func() { fake.accepted = ""; clear(fake.outposts) }), Config: config("prod")},
		resource.TestStep{PreConfig: accept("GET /api/outposts/identities/{id}"), RefreshState: true, ExpectError: unknown},
		resource.TestStep{PreConfig: accept("GET /api/configurations/outposts/{id}"), RefreshState: true, ExpectError: unknown},
		resource.TestStep{PreConfig: accept("PUT /api/configurations/outposts/{id}"), Config: config("staging"), ExpectError: unknown},
		// The destroy at the end looks for the identity, only to warn about it.
		resource.TestStep{PreConfig: accept("GET /api/outposts/identities"), Config: config("staging")},
	)
}

// Nothing can sign in with this identity: GitHub never signs a token with this subject.
func TestAccOutpost(t *testing.T) {
	name := "tf-acc-" + acctest.RandString(10)
	config := func(cluster string) string {
		return identityBlock(name, "https://token.actions.githubusercontent.com") + outpostBlock(testIdentity+".outpost_hostname", clusterTarget(cluster))
	}
	resource.Test(t, resource.TestCase{
		PreCheck: func() {
			for _, variable := range []string{"SUBIMAGE_ENDPOINT", "SUBIMAGE_CLIENT_ID", "SUBIMAGE_CLIENT_SECRET"} {
				if os.Getenv(variable) == "" {
					t.Fatalf("set %s to a test tenant", variable)
				}
			}
		},
		ProtoV6ProviderFactories: outpostFactories,
		Steps: []resource.TestStep{
			{Config: config(name)},
			{ResourceName: testIdentity, ImportState: true, ImportStateVerify: true},
			{ResourceName: testOutpost, ImportState: true, ImportStateVerify: true},
			{Config: config(name + "-2")},
		},
	})
}

// Terraform normally reads and plans before it changes anything, which hides these
// cases. They still happen with -refresh-only, with -refresh=false, and when somebody
// deletes an item during an apply.
func TestOutpostCallsWithoutAPlan(t *testing.T) {
	fake := newOutpostAPI(t)
	tenant := outpostTenant{fake.tenant(t)}
	target, _ := decodeTarget(api.OutpostResponse{})
	for name, test := range map[string]struct {
		resource framework.Resource
		model    func(address types.String) any
	}{
		"identity": {&outpostIdentityResource{tenant}, func(address types.String) any {
			return outpostIdentityModel{Tenant: address, ID: types.StringValue("missing")}
		}},
		"outpost": {&outpostResource{tenant}, func(address types.String) any {
			return outpostModel{Tenant: address, ID: types.StringValue("missing"), Target: target}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var definition framework.SchemaResponse
			test.resource.Schema(t.Context(), framework.SchemaRequest{}, &definition)
			state := func(address string) tfsdk.State {
				state := tfsdk.State{Schema: definition.Schema, Raw: tftypes.NewValue(definition.Schema.Type().TerraformType(t.Context()), nil)}
				if problems := state.Set(t.Context(), test.model(types.StringValue(address))); problems.HasError() {
					t.Fatal(problems)
				}
				return state
			}
			here, elsewhere := state(fake.URL), state("https://other.example.com")

			var deleted framework.DeleteResponse
			test.resource.Delete(t.Context(), framework.DeleteRequest{State: here}, &deleted)
			if deleted.Diagnostics.HasError() {
				t.Errorf("deleting an item that is already gone: %v", deleted.Diagnostics)
			}

			var deletedElsewhere framework.DeleteResponse
			test.resource.Delete(t.Context(), framework.DeleteRequest{State: elsewhere}, &deletedElsewhere)
			if !deletedElsewhere.Diagnostics.HasError() {
				t.Error("deleted an item of another tenant")
			}

			var updatedElsewhere framework.UpdateResponse
			test.resource.Update(t.Context(), framework.UpdateRequest{State: elsewhere, Plan: tfsdk.Plan(elsewhere)}, &updatedElsewhere)
			if !updatedElsewhere.Diagnostics.HasError() || updatedElsewhere.Diagnostics[0].Summary() != "The state belongs to another tenant" {
				t.Errorf("updating an item of another tenant: %v", updatedElsewhere.Diagnostics)
			}

			fake.old = true
			defer func() { fake.old = false }()
			tenant.tenant.lists.Clear()
			read := framework.ReadResponse{State: here}
			test.resource.Read(t.Context(), framework.ReadRequest{State: here}, &read)
			if !read.Diagnostics.HasError() || read.State.Raw.IsNull() {
				t.Errorf("an old version of Subimage made Terraform forget the item: %v", read.Diagnostics)
			}
		})
	}
}

func TestOutpostIdentityOf(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.identities["one"] = testIdentityItem("one")
	outpost := outpostResource{outpostTenant{fake.tenant(t)}}

	for hostname, want := range map[string]bool{"example-prod-outpost": true, "example-staging-outpost": false, "other-prod-outpost": false} {
		got, err := outpost.identityOf(t.Context(), hostname)
		if err != nil || (got != nil) != want || (want && got.Id != "one") {
			t.Errorf("the identity of %s = %v, %v, want one: %t", hostname, got, err, want)
		}
	}
}
