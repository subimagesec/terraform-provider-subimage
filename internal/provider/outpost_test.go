package provider

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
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

func TestOutpostIdentityIsCreated(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t, resource.TestStep{
		Config: fake.config(identityBlock("prod", testIssuer)),
		ConfigStateChecks: []statecheck.StateCheck{
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("tenant"), knownvalue.StringExact(fake.URL)),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("id"), knownvalue.StringExact("item-1")),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("subject"), knownvalue.StringExact("system:serviceaccount:subimage-outpost:subimage-outpost")),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("audience"), knownvalue.StringExact("api.tailscale.com/item-1")),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("tag"), knownvalue.StringExact("tag:example-prod-outpost")),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("outpost_tenant_id"), knownvalue.StringExact("example")),
			statecheck.ExpectKnownValue(testIdentity, tfjsonpath.New("outpost_hostname"), knownvalue.StringExact("example-prod-outpost")),
		},
		Check: fake.holds("identity item-1: prod"),
	})
}

func TestOutpostIdentityIsImported(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer))},
		resource.TestStep{ResourceName: testIdentity, ImportState: true, ImportStateVerify: true},
	)
}

func TestOutpostIdentityIsReplacedByAChange(t *testing.T) {
	for name, test := range map[string]struct{ changed, want string }{
		"name":    {identityBlock("east", testIssuer), "identity item-2: east"},
		"issuer":  {identityBlock("prod", "https://oidc.example.com/id/other"), "identity item-2: prod"},
		"subject": {identityBlock("prod", testIssuer, `  subject = "system:serviceaccount:other:outpost"`), "identity item-2: prod"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			outpostSteps(t,
				resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer)), Check: fake.holds("identity item-1: prod")},
				resource.TestStep{Config: fake.config(test.changed), Check: fake.holds(test.want)},
			)
		})
	}
}

func TestOutpostDeletedBySomebodyIsCreatedAgain(t *testing.T) {
	for name, test := range map[string]struct{ blocks, first, second string }{
		"identity": {identityBlock("prod", testIssuer), "identity item-1: prod", "identity item-2: prod"},
		"outpost":  {outpostBlock(`"one"`, clusterTarget("prod")), "outpost item-1: one, self_managed_cluster prod", "outpost item-2: one, self_managed_cluster prod"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			outpostSteps(t,
				resource.TestStep{Config: fake.config(test.blocks), Check: fake.holds(test.first)},
				resource.TestStep{
					PreConfig: fake.change(func() { clear(fake.identities); clear(fake.outposts) }),
					Config:    fake.config(test.blocks), Check: fake.holds(test.second),
				},
			)
		})
	}
}

// Subimage saves the issuer without the slash that the configuration has.
func TestOutpostIdentityImportedWithAnotherIssuerSpellingStays(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.identities["existing"] = testIdentityItem("existing")
	outpostSteps(t,
		resource.TestStep{
			Config:       fake.config(identityBlock("prod", "https://oidc.example.com/id/prod/")),
			ResourceName: testIdentity, ImportState: true, ImportStateId: "existing", ImportStatePersist: true,
		},
		resource.TestStep{
			Config: fake.config(identityBlock("prod", "https://oidc.example.com/id/prod/")),
			Check:  fake.holds("identity existing: prod"),
		},
	)
}

// Terraform refuses a create that changes a value from the configuration, and
// Subimage saves both of these as https://oidc.example.com/id/prod.
func TestOutpostIdentityKeepsTheConfiguredIssuer(t *testing.T) {
	for name, issuer := range map[string]string{
		"slash at the end":         "https://oidc.example.com/id/prod/",
		"new line, as from a file": "https://oidc.example.com/id/prod\n",
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			outpostSteps(t, resource.TestStep{
				Config: fake.config(identityBlock("prod", issuer)),
				Check:  resource.TestCheckResourceAttr(testIdentity, "issuer", issuer),
			})
		})
	}
}

func TestOutpostIdentityPlanAcceptsAPublicIssuer(t *testing.T) {
	fake := newOutpostAPI(t)
	for name, issuer := range map[string]string{
		"path":                    "https://oidc.example.com/id/prod",
		"capital letters, port":   "HTTPS://OIDC.example.com:8443/id",
		"host starts with number": "https://1password.example.com",
		"500 characters":          "https://oidc.example.com/" + strings.Repeat("a", 475),
	} {
		t.Run(name, func(t *testing.T) {
			outpostSteps(t, resource.TestStep{Config: fake.config(identityBlock("prod", issuer)), PlanOnly: true, ExpectNonEmptyPlan: true})
		})
	}
}

// Terraform deletes an identity before it creates the replacement, so the plan has to
// refuse what the create would.
func TestOutpostIdentityPlanRefusesABadIssuer(t *testing.T) {
	// The message ends here, because the value can hold a password.
	problem := regexp.MustCompile(says("The value must be an https:// address with a host name, not an IP address, and have up to 500 characters. It can't have a user name, a password, a query, a fragment, or a wildcard.").String() + `\s*$`)
	fake := newOutpostAPI(t)
	for name, issuer := range map[string]string{
		"501 characters":        "https://oidc.example.com/" + strings.Repeat("a", 476),
		"empty":                 "",
		"no scheme":             "oidc.example.com",
		"no encryption":         "http://oidc.example.com",
		"no host":               "https://",
		"password":              "https://user:hunter2@oidc.example.com",
		"user name":             "https://user@oidc.example.com",
		"query":                 "https://oidc.example.com?key=hunter2",
		"empty query":           "https://oidc.example.com/id?",
		"fragment":              "https://oidc.example.com/id#hunter2",
		"wildcard":              "https://oidc.example.com/*",
		"port out of range":     "https://oidc.example.com:99999",
		"IP address":            "https://127.0.0.1",
		"short IP address":      "https://127.1",
		"hex IP address":        "https://0x7f.1",
		"decimal IP address":    "https://2130706433",
		"IP address, version 6": "https://[2001:db8::1]/id",
	} {
		t.Run(name, func(t *testing.T) {
			outpostSteps(t, resource.TestStep{Config: fake.config(identityBlock("prod", issuer)), PlanOnly: true, ExpectError: problem})
		})
	}
}

func TestOutpostIdentityPlanRefusesABadNameOrSubject(t *testing.T) {
	const badName, badSubject = "must have 1 to 40 lowercase letters, digits, and hyphens, and can't start with a hyphen", "must have 1 to 256 characters, without spaces or wildcards"
	fake := newOutpostAPI(t)
	for name, test := range map[string]struct{ block, want string }{
		"capital letter in the name": {identityBlock("Prod", testIssuer), badName},
		"hyphen before the name":     {identityBlock("-prod", testIssuer), badName},
		"name of 41 characters":      {identityBlock(strings.Repeat("a", 41), testIssuer), badName},
		"wildcard in the subject":    {identityBlock("prod", testIssuer, `  subject = "system:serviceaccount:*"`), badSubject},
		"space in the subject":       {identityBlock("prod", testIssuer, `  subject = "system serviceaccount"`), badSubject},
		"subject of 257 characters":  {identityBlock("prod", testIssuer, `  subject = "`+strings.Repeat("a", 257)+`"`), badSubject},
	} {
		t.Run(name, func(t *testing.T) {
			outpostSteps(t, resource.TestStep{Config: fake.config(test.block), PlanOnly: true, ExpectError: says(test.want)})
		})
	}
}

func TestOutpostIdentityOfANewClusterSaysToWait(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.issuerDown = true
	outpostSteps(t, resource.TestStep{
		Config:      fake.config(identityBlock("prod", testIssuer)),
		ExpectError: says("The issuer of a new cluster can take a few minutes to answer, so wait, and then apply again."),
	})
}

func TestOutpostIdentityCreatedBeforeTheOldOneIsDeletedIsRefused(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer, createFirst))},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", "https://oidc.example.com/id/other", createFirst)),
			ExpectError: says("If Terraform is replacing this identity, remove create_before_destroy"),
		},
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer, createFirst)), Check: fake.holds("identity item-1: prod")},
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
		"server":                   `{ kind = "server", url = "https://jamf.example.com:8443" }`,
		"server without a URL":     `{ kind = "server" }`,
		"self-managed cluster":     clusterTarget("prod"),
		"EKS cluster":              `{ kind = "eks_cluster", arn = "arn:aws-us-gov:eks:us-gov-west-1:123456789012:cluster/prod" }`,
		"GKE cluster":              `{ kind = "gke_cluster", resource_name = "projects/example/locations/us-central1/clusters/prod" }`,
		"AKS cluster":              `{ kind = "aks_cluster", resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.ContainerService/managedClusters/prod" }`,
		"AKS cluster in lowercase": `{ kind = "aks_cluster", resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/example/providers/microsoft.containerservice/managedclusters/prod" }`,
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

func TestOutpostPlanRefusesABadHostnameOrTarget(t *testing.T) {
	fake := newOutpostAPI(t)
	for _, test := range []struct{ hostname, target, want string }{
		{"example.tail1234.ts.net", clusterTarget("prod"), "without the .ts.net domain"},
		{"-example", clusterTarget("prod"), "must be a machine name"},
		{"example", `{ kind = "vm" }`, "must be server, self_managed_cluster, eks_cluster, gke_cluster, or aks_cluster"},
		{"example", `{ kind = "eks_cluster" }`, "A target of the kind eks_cluster needs arn."},
		{"example", `{ kind = "server", name = "prod" }`, "name is only for a target of the kind self_managed_cluster."},
		{"example", `{ kind = "server", url = "https://user:hunter2@jamf.example.com" }`, "must have only a scheme, a host, and an optional port"},
		{"example", `{ kind = "server", url = "https://jamf.example.com/" }`, "must have only a scheme, a host, and an optional port"},
		{"example", clusterTarget("arn:prod"), "letters, digits, dots, underscores, and hyphens"},
		{"example", `{ kind = "eks_cluster", arn = "arn:aws:ecs:us-east-1:123456789012:cluster/prod" }`, "must be the ARN of an EKS cluster"},
		{"example", `{ kind = "gke_cluster", resource_name = "projects/123/locations/us-central1/clusters/prod" }`, "must be the resource name of a GKE cluster"},
		{"example", `{ kind = "aks_cluster", resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.Compute/virtualMachines/prod" }`, "must be the resource ID of an AKS cluster"},
		{"example", `{ kind = "aks_cluster", resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.ContainerService/managedClusters/teſt" }`, "must be the resource ID of an AKS cluster"},
	} {
		t.Run(test.hostname+" "+test.target, func(t *testing.T) {
			outpostSteps(t, resource.TestStep{
				Config: fake.config(outpostBlock(fmt.Sprintf("%q", test.hostname), test.target)), PlanOnly: true, ExpectError: says(test.want),
			})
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
			Check: fake.holds("outpost item-1: example-prod-outpost, self_managed_cluster prod"),
		},
	)
}

// Somebody, or Subimage itself, changes the address between Terraform's plan and its
// change to the hostname.
func TestOutpostRenameKeepsAnAddressThatChangedAfterThePlan(t *testing.T) {
	for name, test := range map[string]struct {
		target  string
		address any
		// drifts is whether the next plan shows the change.
		drifts bool
	}{
		"address in the configuration": {`{ kind = "server", url = "https://old.example.com" }`, "https://old.example.com", true},
		"address from Subimage":        {`{ kind = "server" }`, "https://old.example.com", false},
		"no address yet":               {`{ kind = "server" }`, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			address := func(url any) func() {
				return func() { fake.outposts["item-1"]["target"].(outpostJSON)["url"] = url }
			}
			outpostSteps(t,
				resource.TestStep{Config: fake.config(outpostBlock(`"one"`, test.target))},
				resource.TestStep{PreConfig: fake.change(address(test.address)), RefreshState: true},
				resource.TestStep{
					PreConfig: fake.change(func() { fake.beforeUpdate = address("https://new.example.com") }),
					Config:    fake.config(outpostBlock(`"two"`, test.target)),
					Check:     fake.holds("outpost item-1: two, server https://new.example.com"), ExpectNonEmptyPlan: test.drifts,
				},
			)
		})
	}
}

// Subimage fills in the address of a server when a configuration starts to use the
// outpost.
func TestOutpostAddressFromSubimageIsNotAChangeToUndo(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, `{ kind = "server" }`)), Check: resource.TestCheckNoResourceAttr(testOutpost, "target.url")},
		resource.TestStep{
			PreConfig: fake.change(func() {
				fake.outposts["item-1"]["target"].(outpostJSON)["url"] = "https://jamf.example.com"
			}),
			Config:           fake.config(outpostBlock(`"one"`, `{ kind = "server" }`)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
		},
	)
}

func TestOutpostRenamePlanKnowsTheAddressFromSubimage(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, `{ kind = "server" }`))},
		resource.TestStep{
			PreConfig: fake.change(func() {
				fake.outposts["item-1"]["target"].(outpostJSON)["url"] = "https://jamf.example.com"
			}),
			Config: fake.config(outpostBlock(`"two"`, `{ kind = "server" }`)),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectKnownValue(testOutpost, tfjsonpath.New("target").AtMapKey("url"), knownvalue.StringExact("https://jamf.example.com")),
			}},
		},
	)
}

func TestOutpostServerWithAnAddressBecomesACluster(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, `{ kind = "server" }`))},
		resource.TestStep{
			PreConfig: fake.change(func() {
				fake.outposts["item-1"]["target"].(outpostJSON)["url"] = "https://jamf.example.com"
			}),
			Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod"))),
			Check:  fake.holds("outpost item-1: one, self_managed_cluster prod"),
		},
	)
}

func TestOutpostChangesInPlace(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod")))},
		resource.TestStep{
			Config: fake.config(outpostBlock(`"two"`, clusterTarget("staging"))),
			Check:  fake.holds("outpost item-1: two, self_managed_cluster staging"),
		},
	)
}

func TestOutpostChangedBySomebodyIsChangedBack(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod")))},
		resource.TestStep{
			PreConfig: fake.change(func() {
				fake.outposts["item-1"]["hostname"] = "two"
				fake.outposts["item-1"]["target"] = outpostJSON{"kind": "self_managed_cluster", "name": "staging"}
			}),
			Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod"))),
			Check:  fake.holds("outpost item-1: one, self_managed_cluster prod"),
		},
	)
}

// An outpost from before Subimage recorded targets has none.
func TestOutpostWithoutATargetGetsOneWhileItIsInUse(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod")))},
		resource.TestStep{
			PreConfig: fake.change(func() {
				fake.outposts["item-1"]["target"] = nil
				fake.usedBy["item-1"] = "configuration-1"
			}),
			Config: fake.config(outpostBlock(`"one"`, clusterTarget("prod"))),
			Check:  fake.holds("outpost item-1: one, self_managed_cluster prod"),
		},
		fake.noLongerInUse(),
	)
}

// An outpost keeps its connection, so a configuration can use it all the time.
func TestOutpostInUseStaysWhenItsIdentityIsReplaced(t *testing.T) {
	fake := newOutpostAPI(t)
	outpost := outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod"))
	outpostSteps(t,
		resource.TestStep{
			Config: fake.config(identityBlock("prod", testIssuer), outpost),
			Check:  fake.holds("identity item-1: prod", "outpost item-2: example-prod-outpost, self_managed_cluster prod"),
		},
		resource.TestStep{
			PreConfig: fake.change(func() { fake.usedBy["item-2"] = "configuration-1" }),
			Config:    fake.config(identityBlock("prod", "https://oidc.example.com/id/other"), outpost),
			ConfigPlanChecks: expectActions(map[string]plancheck.ResourceActionType{
				testIdentity: plancheck.ResourceActionDestroyBeforeCreate, testOutpost: plancheck.ResourceActionNoop,
			}),
			Check: fake.holds("identity item-3: prod", "outpost item-2: example-prod-outpost, self_managed_cluster prod"),
		},
		fake.noLongerInUse(),
	)
}

func TestOutpostInUseIsRenamedWithItsIdentityInOneApply(t *testing.T) {
	fake := newOutpostAPI(t)
	outpost := outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod"))
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer), outpost)},
		resource.TestStep{
			PreConfig: fake.change(func() { fake.usedBy["item-2"] = "configuration-1" }),
			Config:    fake.config(identityBlock("east", testIssuer), outpost),
			Check:     fake.holds("identity item-3: east", "outpost item-2: example-east-outpost, self_managed_cluster prod"),
		},
		fake.noLongerInUse(),
	)
}

func TestOutpostRenamedWithoutItsIdentityIsRefused(t *testing.T) {
	fake := newOutpostAPI(t)
	outpostSteps(t,
		resource.TestStep{Config: fake.config(identityBlock("prod", testIssuer), outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")))},
		resource.TestStep{
			Config:      fake.config(identityBlock("prod", testIssuer), outpostBlock(`"example-east-outpost"`, clusterTarget("prod"))),
			ExpectError: says("If Terraform manages the identity, change its name there"),
		},
	)
}

func TestOutpostInUseIsNotReplaced(t *testing.T) {
	for name, test := range map[string]struct {
		changed string
		replace []string
		want    string
	}{
		"new target": {
			outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("staging")), nil,
			"so this takes two applies. First, remove the outpost from the configuration, and apply.",
		},
		"replacement": {
			outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod")), []string{testOutpost},
			"remove it from configuration-1 first (HTTP 409, outpost_in_use)",
		},
		"replacement with create_before_destroy": {
			outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod"), createFirst), []string{testOutpost},
			"If Terraform is replacing this outpost, remove create_before_destroy.",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			first := fake.config(identityBlock("prod", testIssuer), outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod")))
			outpostSteps(t,
				resource.TestStep{Config: first},
				resource.TestStep{
					PreConfig: fake.change(func() { fake.usedBy["item-2"] = "configuration-1" }),
					Config:    fake.config(identityBlock("prod", testIssuer), test.changed), Taint: test.replace,
					ExpectError: says(test.want),
				},
				resource.TestStep{
					PreConfig: fake.change(func() { clear(fake.usedBy) }), RefreshState: true, ExpectNonEmptyPlan: true,
					Check: fake.holds("identity item-1: prod", "outpost item-2: example-prod-outpost, self_managed_cluster prod"),
				},
			)
		})
	}
}

func TestOutpostIsReplacedAndItsIdentityStays(t *testing.T) {
	fake := newOutpostAPI(t)
	config := fake.config(identityBlock("prod", testIssuer), outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod")))
	outpostSteps(t,
		resource.TestStep{Config: config, Check: fake.holds("identity item-1: prod", "outpost item-2: example-prod-outpost, self_managed_cluster prod")},
		resource.TestStep{
			Config: config, Taint: []string{testOutpost},
			Check: fake.holds("identity item-1: prod", "outpost item-3: example-prod-outpost, self_managed_cluster prod"),
		},
	)
}

// An older version of Subimage deletes the identity with the outpost.
func TestOutpostReplacedOnAnOlderTenantGetsItsIdentityBackWithTheNextApply(t *testing.T) {
	fake := newOutpostAPI(t)
	fake.ignoresKeep = true
	config := fake.config(identityBlock("prod", testIssuer), outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget("prod")))
	outpostSteps(t,
		resource.TestStep{Config: config},
		resource.TestStep{
			Config: config, Taint: []string{testOutpost}, ExpectNonEmptyPlan: true,
			Check: fake.holds("outpost item-3: example-prod-outpost, self_managed_cluster prod"),
		},
		resource.TestStep{Config: config, Check: fake.holds("identity item-4: prod", "outpost item-3: example-prod-outpost, self_managed_cluster prod")},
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

func TestOutpostDeleteWarnsUnlessItsIdentityIsThere(t *testing.T) {
	const gone, unclear = "WARNING: The outpost's identity is gone too", "WARNING: Can't tell whether the outpost's identity still exists"
	hide := func(fake *outpostAPI) { fake.accepted = "GET /api/outposts/identities" }
	for name, test := range map[string]struct {
		hostname string
		tenant   func(*outpostAPI)
		want     []string
	}{
		"identity stays":               {"example-prod-outpost", func(*outpostAPI) {}, nil},
		"identity stays, lost answer":  {"example-prod-outpost", func(f *outpostAPI) { f.loseAnswer = true }, nil},
		"outpost without an identity":  {"example-staging-outpost", func(f *outpostAPI) { f.afterDelete = func() { clear(f.identities) } }, nil},
		"older tenant":                 {"example-prod-outpost", func(f *outpostAPI) { f.ignoresKeep = true }, []string{gone}},
		"older tenant, lost answer":    {"example-prod-outpost", func(f *outpostAPI) { f.ignoresKeep, f.loseAnswer = true, true }, []string{gone}},
		"unreadable":                   {"example-prod-outpost", hide, []string{unclear}},
		"unreadable after":             {"example-prod-outpost", func(f *outpostAPI) { f.afterDelete = func() { hide(f) } }, []string{unclear}},
		"unreadable before, then kept": {"example-prod-outpost", func(f *outpostAPI) { hide(f); f.afterDelete = func() { f.accepted = "" } }, nil},
		"unreadable before, then gone": {"example-prod-outpost", func(f *outpostAPI) { hide(f); f.ignoresKeep = true; f.afterDelete = func() { f.accepted = "" } }, []string{unclear}},
		"somebody made another one": {"example-prod-outpost", func(f *outpostAPI) {
			f.ignoresKeep = true
			f.afterDelete = func() { f.identities["two"] = testIdentityItem("two") }
		}, []string{gone}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.identities["one"] = testIdentityItem("one")
			fake.outposts["outpost"] = testOutpostItem("outpost", test.hostname)
			test.tenant(fake)

			got := deleteOutpost(t, fake, "outpost")

			if !slices.Equal(got, test.want) {
				t.Errorf("the delete says %q, want %q", got, test.want)
			}
			if len(fake.outposts) != 0 {
				t.Error("the outpost still exists")
			}
		})
	}
}

// deleteOutpost imports an outpost and deletes it, and returns what the provider says
// about the delete. It sends what Terraform sends, because Terraform's test framework
// doesn't show warnings.
func deleteOutpost(t *testing.T, fake *outpostAPI, id string) []string {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	server, err := outpostFactories["subimage"]()
	must(err)
	schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	must(err)
	settings, outpost := schemas.Provider.ValueType(), schemas.ResourceSchemas["subimage_outpost"].ValueType()
	config, err := tfprotov6.NewDynamicValue(settings, tftypes.NewValue(settings, map[string]tftypes.Value{
		"endpoint": tftypes.NewValue(tftypes.String, fake.URL), "client_id": tftypes.NewValue(tftypes.String, "id"), "client_secret": tftypes.NewValue(tftypes.String, "secret"),
	}))
	must(err)
	_, err = server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &config})
	must(err)
	imported, err := server.ImportResourceState(ctx, &tfprotov6.ImportResourceStateRequest{TypeName: "subimage_outpost", ID: id})
	must(err)
	read, err := server.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "subimage_outpost", CurrentState: imported.ImportedResources[0].State})
	must(err)
	nothing, err := tfprotov6.NewDynamicValue(outpost, tftypes.NewValue(outpost, nil))
	must(err)
	deleted, err := server.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{TypeName: "subimage_outpost", PriorState: read.NewState, PlannedState: &nothing, Config: &nothing})
	must(err)
	var said []string
	for _, diagnostic := range deleted.Diagnostics {
		said = append(said, diagnostic.Severity.String()+": "+diagnostic.Summary)
	}
	return said
}

func testOutpostItem(id, hostname string) outpostJSON {
	return outpostJSON{
		"outpost_id": id, "hostname": hostname, "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
		"target": outpostJSON{"kind": "self_managed_cluster", "name": "prod"},
	}
}

func TestOutpostDeleteWorksAfterALostAnswer(t *testing.T) {
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			outpostSteps(t,
				resource.TestStep{Config: fake.config(blocks)},
				resource.TestStep{PreConfig: fake.change(func() { fake.loseAnswer = true }), Config: fake.config(blocks), Destroy: true},
			)
			if fake.loseAnswer || len(fake.holding()) != 0 {
				t.Errorf("the tenant has %q, want nothing after a lost answer", fake.holding())
			}
		})
	}
}

// With -refresh=false, Terraform doesn't notice that the identity is gone, and sends
// the delete.
func TestOutpostIdentityDeletedBySomebodyCanBeDestroyed(t *testing.T) {
	for name, deleted := range map[string]map[string]bool{
		"Subimage answers 200": {"item-1": true},
		"Subimage answers 404": {},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			config := fake.config(identityBlock("prod", testIssuer))
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: outpostFactories,
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps: []resource.TestStep{
					{Config: config, Check: fake.holds("identity item-1: prod")},
					{
						PreConfig: fake.change(func() { clear(fake.identities); fake.deletedIdentities = deleted }),
						Config:    config, Destroy: true,
					},
				},
			})
		})
	}
}

func testIdentityItem(id string) outpostJSON {
	return outpostJSON{
		"id": id, "name": "prod", "issuer": testIssuer, "subject": defaultOutpostSubject,
		"audience": "api.tailscale.com/" + id, "tag": "tag:example-prod-outpost", "created_at": "2026-01-01T00:00:00Z",
	}
}

func TestOutpostCreateSaysToImportTheOneThatExists(t *testing.T) {
	for name, test := range map[string]struct{ block, want string }{
		"same hostname": {outpostBlock(`"one"`, clusterTarget("staging")), "Import the outpost that has this hostname, or choose another hostname."},
		"same cluster":  {outpostBlock(`"two"`, clusterTarget("prod")), "A cluster can have only one outpost. Import the outpost that it has"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.outposts["existing"] = testOutpostItem("existing", "one")
			outpostSteps(t, resource.TestStep{Config: fake.config(test.block), ExpectError: says(test.want)})
		})
	}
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

// With -refresh=false, Terraform changes and deletes without a read first. Both
// tenants have an item with the ID item-1.
func TestOutpostOfAnotherTenantIsLeftAloneWithoutARefresh(t *testing.T) {
	for name, test := range map[string]struct {
		block, changed string
		destroy        bool
	}{
		"changed identity": {identityBlock("prod", testIssuer), identityBlock("prod", testIssuer+"/"), false},
		"deleted identity": {identityBlock("prod", testIssuer), identityBlock("prod", testIssuer), true},
		"changed outpost":  {outpostBlock(`"one"`, clusterTarget("prod")), outpostBlock(`"two"`, clusterTarget("prod")), false},
		"deleted outpost":  {outpostBlock(`"one"`, clusterTarget("prod")), outpostBlock(`"one"`, clusterTarget("prod")), true},
	} {
		t.Run(name, func(t *testing.T) {
			first, second := newOutpostAPI(t), newOutpostAPI(t)
			second.identities["item-1"] = testIdentityItem("item-1")
			second.outposts["item-1"] = testOutpostItem("item-1", "one")
			resource.UnitTest(t, resource.TestCase{
				ProtoV6ProviderFactories: outpostFactories,
				AdditionalCLIOptions:     &resource.AdditionalCLIOptions{Plan: resource.PlanOptions{NoRefresh: true}},
				Steps: []resource.TestStep{
					{Config: first.config(test.block)},
					{Config: second.config(test.changed), Destroy: test.destroy, ExpectError: says("The state belongs to another tenant")},
					{Config: first.config(test.block), Check: second.holds("identity item-1: prod", "outpost item-1: one, self_managed_cluster prod")},
				},
			})
		})
	}
}

func TestOutpostOnATenantThatIsTooOldIsRefused(t *testing.T) {
	for name, blocks := range map[string]string{
		"identity": identityBlock("prod", testIssuer),
		"outpost":  outpostBlock(`"example-prod-outpost"`, clusterTarget("prod")),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			fake.old = true
			outpostSteps(t, resource.TestStep{Config: fake.config(blocks), PlanOnly: true, ExpectError: says("Your tenant needs a newer version of Subimage")})
		})
	}
}

// Neither a missing path nor a failure may look like a deleted item, because Terraform
// would create it again.
func TestOutpostThatCannotBeReadStaysInTheState(t *testing.T) {
	identity, outpost := identityBlock("prod", testIssuer), outpostBlock(`"one"`, clusterTarget("prod"))
	tooOld := func(fake *outpostAPI) { fake.old = true }
	broken := func(fake *outpostAPI) { fake.broken = true }
	for name, test := range map[string]struct {
		block   string
		problem func(*outpostAPI)
		want    string
	}{
		"identity, older version": {identity, tooOld, "Your tenant needs a newer version of Subimage"},
		"identity, failure":       {identity, broken, "internal_error"},
		"outpost, older version":  {outpost, tooOld, "Your tenant needs a newer version of Subimage"},
		"outpost, failure":        {outpost, broken, "internal_error"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newOutpostAPI(t)
			outpostSteps(t,
				resource.TestStep{Config: fake.config(test.block)},
				resource.TestStep{PreConfig: fake.change(func() { test.problem(fake) }), RefreshState: true, ExpectError: says(test.want)},
				resource.TestStep{
					PreConfig: fake.change(func() { fake.old, fake.broken = false, false }), Config: fake.config(test.block),
					ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}},
				},
			)
		})
	}
}

// The endpoint answers 202, which isn't in the API's description.
func TestOutpostStopsAtAnUnknownAnswer(t *testing.T) {
	fresh := func(fake *outpostAPI, name, cluster string) string {
		return fake.config(identityBlock(name, testIssuer), outpostBlock("subimage_outpost_identity.test.outpost_hostname", clusterTarget(cluster)))
	}
	for path, step := range map[string]func(*outpostAPI) resource.TestStep{
		"GET /api/configurations/outposts/setup": func(f *outpostAPI) resource.TestStep { return resource.TestStep{Config: fresh(f, "east", "prod")} },
		"POST /api/outposts/identities":          func(f *outpostAPI) resource.TestStep { return resource.TestStep{Config: fresh(f, "east", "prod")} },
		"POST /api/configurations/outposts": func(f *outpostAPI) resource.TestStep {
			return resource.TestStep{Config: fresh(f, "prod", "prod"), Taint: []string{testOutpost}}
		},
		"GET /api/outposts/identities/{id}":     func(*outpostAPI) resource.TestStep { return resource.TestStep{RefreshState: true} },
		"GET /api/configurations/outposts/{id}": func(*outpostAPI) resource.TestStep { return resource.TestStep{RefreshState: true} },
		"PUT /api/configurations/outposts/{id}": func(f *outpostAPI) resource.TestStep { return resource.TestStep{Config: fresh(f, "prod", "staging")} },
	} {
		t.Run(path, func(t *testing.T) {
			fake := newOutpostAPI(t)
			stopped := step(fake)
			stopped.PreConfig = fake.change(func() { fake.accepted = path })
			stopped.ExpectError = says("this version of the provider doesn't know")
			outpostSteps(t,
				resource.TestStep{Config: fresh(fake, "prod", "prod")},
				stopped,
				resource.TestStep{PreConfig: fake.change(func() { fake.accepted = "" }), RefreshState: true, ExpectNonEmptyPlan: true},
			)
		})
	}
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
