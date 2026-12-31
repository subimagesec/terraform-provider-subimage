package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// These tests prove configurationFake. They send the same requests to the fake and,
// with TF_ACC=1, to the tenant in the SUBIMAGE_ environment variables, and want the
// same answers from both.
//
// On a tenant, they make configurations and outposts whose clusters have a name that
// starts with tf-acc-, and delete them again. Nothing that they make can run: each
// configuration is off, or has no cluster.

const (
	jsonAnswer = "application/json"
	textAnswer = "text/plain"

	notJSON             = `null`
	refusedFields       = `{details:null error:string message:string success:boolean}`
	refusedBodyFields   = `{details:{errors:[{loc:[string] msg:string type:string}]} error:string message:string success:boolean}`
	refusedNameFields   = `{details:{message:string validation_errors:[{loc:[number string] msg:string type:string url:string}]} error:string message:string success:boolean}`
	refusedValueFields  = `{details:{message:string validation_errors:[{loc:[string] msg:string type:string url:string}]} error:string message:string success:boolean}`
	deletedFields       = `{error:null message:string success:boolean}`
	noOutpostFields     = `{bindings:[] configuration_id:string covered_elsewhere:[] created_at:string enabled:boolean outpost_id:null readiness:{reasons:[{code:string fix:string message:string subject:{id:string kind:string}}] status:string warnings:[]} revision:number state:{clusters:[{name:string}]} target_outpost_ids:{} triggers:list type_id:string updated_at:string}`
	noClusterFields     = `{bindings:[] configuration_id:string covered_elsewhere:[] created_at:string enabled:boolean outpost_id:null readiness:{reasons:[{code:string fix:string message:string subject:{id:string kind:string}}] status:string warnings:[]} revision:number state:{clusters:[]} target_outpost_ids:{} triggers:list type_id:string updated_at:string}`
	withOutpostFields   = `{bindings:[] configuration_id:string covered_elsewhere:[] created_at:string enabled:boolean outpost_id:null readiness:{reasons:[] status:string warnings:[]} revision:number state:{clusters:[{name:string}]} target_outpost_ids:{tf-acc-alpha:string} triggers:list type_id:string updated_at:string}`
	withDefaultsFields  = `{bindings:[] configuration_id:string covered_elsewhere:[] created_at:string enabled:boolean outpost_id:null readiness:{reasons:[{code:string fix:string message:string subject:{id:string kind:string}}] status:string warnings:[]} revision:number state:{findings_lookback_days:number tenant_id:string} target_outpost_ids:{} triggers:list type_id:string updated_at:string}`
	offWithAlpha        = `{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}]}}`
	refusedModelFields  = `{details:{message:string validation_errors:[{loc:[] msg:string type:string url:string}]} error:string message:string success:boolean}`
	awsFields           = `{bindings:[] configuration_id:string covered_elsewhere:[] created_at:string enabled:boolean outpost_id:null readiness:{reasons:[{code:string fix:string message:string subject:{id:string kind:string}}] status:string warnings:[]} revision:number state:{account_ids:[string] best_effort_mode:boolean cloudtrail_management_events_lookback_hours:number inspector_ecr_in_use_days:number regions:[string] regions_enforced_by_scp:boolean resource_functions:null scan_all_active_organization_accounts:boolean} target_outpost_ids:{} triggers:list type_id:string updated_at:string}`
	configurationsRoute = "/api/configurations"
)

func TestAccFakeMatchesSubimageConfigurationList(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		api.send(t, "GET", "/api/configurations?limit=1", "").
			wants(t, 200, jsonAnswer, "", `{items:list limit:number offset:number total_count:number}`)
	})
}

func TestAccFakeMatchesSubimageConfigurationForm(t *testing.T) {
	for typeID, fields := range map[string]string{
		"kubernetes.self_managed": `{id:string settings_form:[{default:[] description:string name:string options:null placeholder:null required:boolean title:string type:string}] ` +
			`state_schema:{$defs:{SelfManagedCluster:{properties:{name:{description:string examples:[string] maxLength:number minLength:number pattern:string title:string type:string}} required:[string] title:string type:string}} ` +
			`properties:{clusters:{description:string items:{$ref:string} title:string type:string}} title:string type:string}}`,
		"aws.accounts": `{id:string settings_form:[` +
			`{default:[] description:string name:string options:null placeholder:string required:boolean title:string type:string} ` +
			`{default:boolean description:string name:string options:null placeholder:null required:boolean title:string type:string} ` +
			`{default:null description:string name:string options:[string] placeholder:null required:boolean title:string type:string} ` +
			`{default:number description:string name:string options:null placeholder:null required:boolean title:string type:string}] ` +
			`state_schema:{properties:{account_ids:{description:string examples:[string] items:{type:string} title:string type:string} ` +
			`best_effort_mode:{default:boolean description:string title:string type:string} ` +
			`cloudtrail_management_events_lookback_hours:{default:number description:string title:string type:string} ` +
			`inspector_ecr_in_use_days:{default:number description:string title:string type:string} ` +
			`regions:{anyOf:[{items:{type:string} type:string} {type:string}] default:null description:string options:[string] title:string} ` +
			`regions_enforced_by_scp:{default:boolean description:string title:string type:string} ` +
			`resource_functions:{anyOf:[{items:{type:string} type:string} {type:string}] default:null description:string options:[string] title:string} ` +
			`scan_all_active_organization_accounts:{default:boolean description:string title:string type:string}} title:string type:string}}`,
		"tenable.tenant": `{id:string settings_form:[{default:number description:string name:string options:null placeholder:string required:boolean title:string type:string} {default:string description:string name:string options:null placeholder:string required:boolean title:string type:string}] ` +
			`state_schema:{properties:{findings_lookback_days:{default:number description:string examples:[number] minimum:number title:string type:string} tenant_id:{default:string description:string examples:[string] title:string type:string}} title:string type:string}}`,
	} {
		t.Run(typeID, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				api.send(t, "GET", "/api/configurations/types/"+typeID+"/form", "").wants(t, 200, jsonAnswer, "", fields)
			})
		})
	}
}

func TestAccFakeMatchesSubimageMissingConfiguration(t *testing.T) {
	for _, request := range []struct{ method, path, body string }{
		{"GET", "/api/configurations/types/tf-acc-missing/form", ""},
		{"GET", "/api/configurations/tf-acc-missing", ""},
		{"PATCH", "/api/configurations/tf-acc-missing", `{"enabled": false}`},
		{"PATCH", "/api/configurations/tf-acc-missing", `{"enabled": false, "expected_revision": 1}`},
		{"PATCH", "/api/configurations/tf-acc-missing", `{"state": {"clusters": []}, "expected_revision": 1}`},
		{"DELETE", "/api/configurations/tf-acc-missing?delete_orphaned_credentials=false", ""},
	} {
		t.Run(request.method+" "+request.path+" "+request.body, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				api.send(t, request.method, request.path, request.body).wants(t, 404, jsonAnswer, "not_found", refusedFields)
			})
		})
	}
}

// The provider recognizes a version of Subimage without configurations by this answer.
func TestAccFakeMatchesSubimageUnknownConfigurationRoute(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		api.send(t, "GET", "/api/tf-acc-unknown?limit=1", "").wants(t, 404, textAnswer, "", notJSON)
	})
}

func TestAccFakeMatchesSubimageCreatedConfiguration(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		created := api.send(t, "POST", configurationsRoute, offWithAlpha)

		created.wants(t, 201, jsonAnswer, "", noOutpostFields)
		created.has(t, `{"type_id": "kubernetes.self_managed", "enabled": false, "revision": 1, "state": {"clusters": [{"name": "tf-acc-alpha"}]}}`)
		api.send(t, "GET", created.path, "").wants(t, 200, jsonAnswer, "", noOutpostFields)
	})
}

func TestAccFakeMatchesSubimageSpacesAroundAClusterName(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		api.send(t, "POST", configurationsRoute, `{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": " tf-acc-alpha "}]}}`).
			has(t, `{"state": {"clusters": [{"name": "tf-acc-alpha"}]}}`)
	})
}

func TestAccFakeMatchesSubimageRefusedCreate(t *testing.T) {
	for name, test := range map[string]struct {
		body, code, fields string
		status             int
	}{
		"unknown type":                 {`{"type_id": "tf-acc-missing"}`, "unknown_configuration_type", refusedFields, 422},
		"no type":                      {`{"enabled": false}`, "invalid_input", refusedBodyFields, 422},
		"unknown field":                {`{"type_id": "kubernetes.self_managed", "enabled": false, "region": "x"}`, "invalid_input", refusedBodyFields, 422},
		"unknown setting":              {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"region": "x"}}`, "invalid_input", refusedFields, 422},
		"unknown value in a setting":   {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha", "region": "x"}]}}`, "invalid_input", refusedFields, 422},
		"space in a name":              {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf acc"}]}}`, "invalid_input", refusedNameFields, 422},
		"name that is too long":        {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-` + strings.Repeat("a", 247) + `"}]}}`, "invalid_input", refusedNameFields, 422},
		"cluster that is listed twice": {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}, {"name": "tf-acc-alpha"}]}}`, "invalid_input", refusedValueFields, 422},
		"value that is too low":        {`{"type_id": "tenable.tenant", "enabled": false, "state": {"findings_lookback_days": 0}}`, "invalid_input", refusedValueFields, 422},
		"text that is too low":         {`{"type_id": "tenable.tenant", "enabled": false, "state": {"findings_lookback_days": "0"}}`, "invalid_input", refusedValueFields, 422},
		"text that isn't a number":     {`{"type_id": "tenable.tenant", "enabled": false, "state": {"findings_lookback_days": "tf-acc"}}`, "invalid_input", refusedValueFields, 422},
		"account ID that is too short": {`{"type_id": "aws.accounts", "enabled": false, "state": {"account_ids": ["1111"]}}`, "invalid_input", refusedValueFields, 422},
		"unconfirmed regions":          {`{"type_id": "aws.accounts", "enabled": false, "state": {"regions": ["us-east-1"]}}`, "invalid_input", refusedValueFields, 422},
		"unknown region":               {`{"type_id": "aws.accounts", "enabled": false, "state": {"regions": ["tf-acc"], "regions_enforced_by_scp": true}}`, "invalid_input", refusedValueFields, 422},
		"window that is too short":     {`{"type_id": "aws.accounts", "enabled": false, "state": {"inspector_ecr_in_use_days": 1}}`, "invalid_input", refusedValueFields, 422},
		"accounts and organization":    {`{"type_id": "aws.accounts", "enabled": false, "state": {"account_ids": ["111111111111"], "scan_all_active_organization_accounts": true}}`, "invalid_input", refusedModelFields, 422},
		"unknown credential slot":      {`{"type_id": "tenable.tenant", "enabled": false, "bindings": [{"slot": "tf-acc", "credential_id": "tf-acc-missing"}]}`, "invalid_input", refusedFields, 422},
		"missing credential":           {`{"type_id": "tenable.tenant", "enabled": false, "bindings": [{"slot": "read", "credential_id": "tf-acc-missing"}]}`, "not_found", refusedFields, 404},
		"missing outpost":              {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}]}, "target_outpost_ids": {"tf-acc-alpha": "tf-acc-missing"}}`, "not_found", refusedFields, 404},
		"outpost of another cluster":   {`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}]}, "target_outpost_ids": {"tf-acc-bravo": "tf-acc-missing"}}`, "outpost_not_accepted", refusedFields, 422},
		"type without clusters":        {`{"type_id": "tenable.tenant", "enabled": false, "target_outpost_ids": {"tf-acc-alpha": "tf-acc-missing"}}`, "outpost_not_accepted", refusedFields, 422},
	} {
		t.Run(name, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				api.send(t, "POST", configurationsRoute, test.body).wants(t, test.status, jsonAnswer, test.code, test.fields)
			})
		})
	}
}

func TestAccFakeMatchesSubimageRepeatedCreate(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		key := *client.NewIdempotencyKey()
		first := api.create(t, key, offWithAlpha)
		first.wants(t, 201, jsonAnswer, "", noOutpostFields)

		again := api.create(t, key, offWithAlpha)
		again.wants(t, 201, jsonAnswer, "", noOutpostFields)
		if again.path != first.path {
			t.Error("the same key made a second configuration")
		}
		api.create(t, key, `{"type_id": "kubernetes.self_managed", "enabled": false}`).wants(t, 422, jsonAnswer, "idempotency_key_reused", refusedFields)
		api.send(t, "DELETE", first.path, "").wants(t, 200, jsonAnswer, "", deletedFields)
		api.create(t, key, offWithAlpha).wants(t, 409, jsonAnswer, "idempotency_item_missing", refusedFields)
	})
}

func TestAccFakeMatchesSubimageRefusedPatch(t *testing.T) {
	for name, test := range map[string]struct {
		body, code, fields string
		status             int
	}{
		"unknown field":                        {`{"region": "x"}`, "invalid_input", refusedBodyFields, 422},
		"unknown setting":                      {`{"state": {"region": "x"}}`, "invalid_input", refusedFields, 422},
		"outdated revision":                    {`{"state": {"clusters": []}, "expected_revision": 7}`, "configuration_changed", refusedFields, 409},
		"outdated revision, and no settings":   {`{"enabled": false, "expected_revision": 7}`, "configuration_changed", refusedFields, 409},
		"outdated revision, and a bad setting": {`{"state": {"region": "x"}, "expected_revision": 7}`, "configuration_changed", refusedFields, 409},
		"unknown credential slot":              {`{"bindings": [{"slot": "tf-acc", "credential_id": null}]}`, "invalid_input", refusedFields, 422},
		"missing outpost":                      {`{"target_outpost_ids": {"tf-acc-alpha": "tf-acc-missing"}}`, "not_found", refusedFields, 404},
		"outpost of another cluster":           {`{"target_outpost_ids": {"tf-acc-bravo": "tf-acc-missing"}}`, "outpost_not_accepted", refusedFields, 422},
	} {
		t.Run(name, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				created := api.send(t, "POST", configurationsRoute, offWithAlpha)

				api.send(t, "PATCH", created.path, test.body).wants(t, test.status, jsonAnswer, test.code, test.fields)

				api.send(t, "GET", created.path, "").has(t, `{"enabled": false, "revision": 1, "state": {"clusters": [{"name": "tf-acc-alpha"}]}}`)
			})
		})
	}
}

func TestAccFakeMatchesSubimageRevision(t *testing.T) {
	for name, test := range map[string]struct{ body, want string }{
		"settings":             {`{"state": {"clusters": []}, "expected_revision": 1}`, `{"revision": 2}`},
		"the same settings":    {`{"state": {"clusters": [{"name": "tf-acc-alpha"}]}}`, `{"revision": 2}`},
		"outposts":             {`{"target_outpost_ids": {}}`, `{"revision": 2}`},
		"off, and already off": {`{"enabled": false, "expected_revision": 1}`, `{"revision": 1}`},
		"nothing":              {`{}`, `{"revision": 1}`},
	} {
		t.Run(name, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				created := api.send(t, "POST", configurationsRoute, offWithAlpha)

				api.send(t, "PATCH", created.path, test.body).has(t, test.want)
			})
		})
	}
}

// It has no cluster, so nothing can run while it's on.
func TestAccFakeMatchesSubimageTurnedOffConfiguration(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		created := api.send(t, "POST", configurationsRoute, `{"type_id": "kubernetes.self_managed"}`)
		created.has(t, `{"enabled": true, "revision": 1}`)

		off := api.send(t, "PATCH", created.path, `{"enabled": false, "expected_revision": 1}`)

		off.wants(t, 200, jsonAnswer, "", noClusterFields)
		off.has(t, `{"enabled": false, "revision": 2}`)
	})
}

func TestAccFakeMatchesSubimageReadiness(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		outpost := api.makeOutpost(t, "tf-acc-alpha")
		empty := api.send(t, "POST", configurationsRoute, `{"type_id": "kubernetes.self_managed", "enabled": false}`)
		empty.wants(t, 201, jsonAnswer, "", noClusterFields)
		empty.has(t, `{"readiness": {"status": "incomplete", "warnings": [], "reasons": [{"code": "targets_empty", "subject": {"kind": "field", "id": "targets"},
			"message": "This configuration has no targets.", "fix": "Add a cluster's outpost."}]}}`)

		without := api.send(t, "PATCH", empty.path, `{"state": {"clusters": [{"name": "tf-acc-alpha"}]}}`)
		without.wants(t, 200, jsonAnswer, "", noOutpostFields)
		without.has(t, `{"readiness": {"status": "incomplete", "warnings": [], "reasons": [{"code": "outpost_missing", "subject": {"kind": "field", "id": "tf-acc-alpha"},
			"message": "tf-acc-alpha has no outpost.", "fix": "Choose the outpost that reaches tf-acc-alpha."}]}}`)

		with := api.send(t, "PATCH", empty.path, fmt.Sprintf(`{"target_outpost_ids": {"tf-acc-alpha": %q}}`, outpost))
		with.wants(t, 200, jsonAnswer, "", withOutpostFields)
		with.has(t, `{"readiness": {"status": "ready", "warnings": [], "reasons": []}}`)
	})
}

// A request that leaves out the outposts keeps those of the clusters that stay.
func TestAccFakeMatchesSubimageClusterOutposts(t *testing.T) {
	for name, test := range map[string]struct{ body, fields string }{
		"no outposts in the request": {`{"state": {"clusters": [{"name": "tf-acc-alpha"}]}}`, withOutpostFields},
		"null for the outposts":      {`{"state": {"clusters": [{"name": "tf-acc-alpha"}]}, "target_outpost_ids": null}`, noOutpostFields},
		"the cluster goes":           {`{"state": {"clusters": []}}`, noClusterFields},
	} {
		t.Run(name, func(t *testing.T) {
			onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
				outpost := api.makeOutpost(t, "tf-acc-alpha")
				created := api.send(t, "POST", configurationsRoute, fmt.Sprintf(
					`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}]}, "target_outpost_ids": {"tf-acc-alpha": %q}}`, outpost))
				created.wants(t, 201, jsonAnswer, "", withOutpostFields)

				api.send(t, "PATCH", created.path, test.body).wants(t, 200, jsonAnswer, "", test.fields)
			})
		})
	}
}

func TestAccFakeMatchesSubimageOutpostThatReachesAnotherCluster(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		bravo := api.makeOutpost(t, "tf-acc-bravo")

		api.send(t, "POST", configurationsRoute, fmt.Sprintf(
			`{"type_id": "kubernetes.self_managed", "enabled": false, "state": {"clusters": [{"name": "tf-acc-alpha"}]}, "target_outpost_ids": {"tf-acc-alpha": %q}}`, bravo)).
			wants(t, 422, jsonAnswer, "outpost_target_mismatch", refusedFields)
	})
}

// kubernetes.self_managed has no default other than an empty list, and no credential.
func TestAccFakeMatchesSubimageDefaults(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		created := api.send(t, "POST", configurationsRoute, `{"type_id": "tenable.tenant", "enabled": false, "state": {"tenant_id": " tf-acc-alpha "}}`)
		created.wants(t, 201, jsonAnswer, "", withDefaultsFields)
		created.has(t, `{"state": {"tenant_id": "tf-acc-alpha", "findings_lookback_days": 180},
			"readiness": {"status": "incomplete", "warnings": [], "reasons": [{"code": "slot_unbound", "subject": {"kind": "slot", "id": "read"},
			"message": "read is not bound.", "fix": "Bind a credential that grants tenable.read."}]}}`)

		// A setting that the request leaves out stays, and null brings back the default.
		api.send(t, "PATCH", created.path, `{"state": {"findings_lookback_days": 7}}`).has(t, `{"state": {"tenant_id": "tf-acc-alpha", "findings_lookback_days": 7}}`)
		api.send(t, "PATCH", created.path, `{"state": {"findings_lookback_days": null}}`).has(t, `{"state": {"tenant_id": "tf-acc-alpha", "findings_lookback_days": 180}}`)
		// Text can stand for a number.
		api.send(t, "PATCH", created.path, `{"state": {"findings_lookback_days": "7"}}`).has(t, `{"state": {"tenant_id": "tf-acc-alpha", "findings_lookback_days": 7}}`)
		api.send(t, "PATCH", created.path, `{"bindings": [{"slot": "read", "credential_id": null}]}`).wants(t, 200, jsonAnswer, "", withDefaultsFields)
	})
}

func TestAccFakeMatchesSubimageAWSAccounts(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		created := api.send(t, "POST", configurationsRoute, `{"type_id": "aws.accounts", "enabled": false,
			"state": {"account_ids": [" 111111111111 ", "111111111111"], "regions": [" us-east-1 ", "us-east-1"], "regions_enforced_by_scp": true}}`)
		created.wants(t, 201, jsonAnswer, "", awsFields)
		created.has(t, `{"state": {"scan_all_active_organization_accounts": false, "account_ids": ["111111111111"], "resource_functions": null,
				"cloudtrail_management_events_lookback_hours": 24, "inspector_ecr_in_use_days": 0, "best_effort_mode": false,
				"regions": ["us-east-1"], "regions_enforced_by_scp": true},
			"readiness": {"status": "incomplete", "warnings": [], "reasons": [{"code": "slot_unbound", "subject": {"kind": "slot", "id": "read"},
				"message": "read is not bound.", "fix": "Bind a credential that grants aws.assume.scan."}]}}`)

		// Without regions there is nothing to confirm. A resource that Subimage doesn't
		// know stays.
		api.send(t, "PATCH", created.path, `{"state": {"regions": [], "resource_functions": ["tf-acc"], "account_ids": null, "scan_all_active_organization_accounts": true}}`).
			has(t, `{"state": {"scan_all_active_organization_accounts": true, "account_ids": [], "resource_functions": ["tf-acc"],
					"cloudtrail_management_events_lookback_hours": 24, "inspector_ecr_in_use_days": 0, "best_effort_mode": false,
					"regions": null, "regions_enforced_by_scp": false},
				"readiness": {"status": "incomplete", "warnings": [], "reasons": [
					{"code": "targets_empty", "subject": {"kind": "field", "id": "targets"}, "message": "This configuration has no targets.",
						"fix": "List the accounts to scan. To scan the organization, verify the bound credential again so Subimage lists its accounts."},
					{"code": "slot_unbound", "subject": {"kind": "slot", "id": "read"}, "message": "read is not bound.", "fix": "Bind a credential that grants aws.assume.scan."}]}}`)
	})
}

func TestAccFakeMatchesSubimageDeletedConfiguration(t *testing.T) {
	onFakeAndTenant(t, func(t *testing.T, api *configurationContract) {
		created := api.send(t, "POST", configurationsRoute, offWithAlpha)

		api.send(t, "DELETE", created.path+"?delete_orphaned_credentials=false", "").wants(t, 200, jsonAnswer, "", deletedFields)

		api.send(t, "GET", created.path, "").wants(t, 404, jsonAnswer, "not_found", refusedFields)
	})
}

// configurationContract is the fake or a tenant.
type configurationContract struct {
	http             *http.Client
	endpoint, suffix string
}

func onFakeAndTenant(t *testing.T, test func(*testing.T, *configurationContract)) {
	t.Run("fake", func(t *testing.T) {
		newConfigurationFake(t)
		test(t, newConfigurationContract())
	})
	if os.Getenv("TF_ACC") != "" {
		t.Run("tenant", func(t *testing.T) { test(t, newConfigurationContract()) })
	}
}

// newConfigurationContract reads the SUBIMAGE_ variables, which the fake sets too.
func newConfigurationContract() *configurationContract {
	signIn := clientcredentials.Config{
		TokenURL: os.Getenv("SUBIMAGE_TOKEN_URL"), AuthStyle: oauth2.AuthStyleInParams,
		ClientID: os.Getenv("SUBIMAGE_CLIENT_ID"), ClientSecret: os.Getenv("SUBIMAGE_CLIENT_SECRET"),
	}
	if signIn.TokenURL == "" {
		signIn.TokenURL = client.DefaultTokenURL
	}
	// Another host must get neither the client secret nor the token.
	plain := &http.Client{
		Timeout:       time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// The context of the test ends before its cleanup.
	signedIn := signIn.Client(context.WithValue(context.Background(), oauth2.HTTPClient, plain))
	signedIn.Timeout, signedIn.CheckRedirect = plain.Timeout, plain.CheckRedirect
	return &configurationContract{
		http: signedIn, endpoint: strings.TrimRight(os.Getenv("SUBIMAGE_ENDPOINT"), "/"), suffix: "-" + acctest.RandString(8),
	}
}

type configurationReply struct {
	request     string
	status      int
	contentType string
	body        any
	path        string // Of the configuration in the answer.
}

func (c *configurationContract) send(t *testing.T, method, path, body string) configurationReply {
	t.Helper()
	return c.sendWithKey(t, method, path, body, *client.NewIdempotencyKey())
}

func (c *configurationContract) create(t *testing.T, key, body string) configurationReply {
	t.Helper()
	return c.sendWithKey(t, "POST", configurationsRoute, body, key)
}

func (c *configurationContract) sendWithKey(t *testing.T, method, path, body, key string) configurationReply {
	t.Helper()
	// The names get a suffix, because two runs can use the same tenant at once.
	toUnique := strings.NewReplacer("tf-acc-alpha", "tf-acc-alpha"+c.suffix, "tf-acc-bravo", "tf-acc-bravo"+c.suffix)
	fromUnique := strings.NewReplacer("tf-acc-alpha"+c.suffix, "tf-acc-alpha", "tf-acc-bravo"+c.suffix, "tf-acc-bravo")

	request, err := http.NewRequest(method, c.endpoint+path, strings.NewReader(toUnique.Replace(body)))
	if err != nil {
		t.Fatal("SUBIMAGE_ENDPOINT isn't a URL")
	}
	if body != "" {
		request.Header.Set("Content-Type", jsonAnswer)
	}
	if method == "POST" {
		request.Header.Set("Idempotency-Key", key)
	}
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatalf("%s got no answer: %T", method, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s got only a part of the answer: %T", method, err)
	}

	contentType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	reply := configurationReply{request: method + " " + body, status: response.StatusCode, contentType: contentType}
	_ = json.Unmarshal([]byte(fromUnique.Replace(string(raw))), &reply.body)
	fields, _ := reply.body.(map[string]any)
	if id, ok := fields["configuration_id"].(string); ok {
		reply.path = configurationsRoute + "/" + id
	}
	if method == "POST" && reply.path != "" {
		c.deleteAtTheEnd(t, reply.path)
	}
	return reply
}

// makeOutpost makes the record of an outpost, which nothing runs for. The provider
// doesn't send this request here, so the test doesn't compare its answer.
func (c *configurationContract) makeOutpost(t *testing.T, cluster string) string {
	t.Helper()
	made := c.sendWithKey(t, "POST", "/api/configurations/outposts",
		fmt.Sprintf(`{"hostname": %q, "target": {"kind": "self_managed_cluster", "name": %q}}`, cluster, cluster), *client.NewIdempotencyKey())
	fields, _ := made.body.(map[string]any)
	id, ok := fields["outpost_id"].(string)
	if !ok {
		t.Fatalf("can't make an outpost: HTTP %d", made.status)
	}
	c.deleteAtTheEnd(t, "/api/configurations/outposts/"+id+"?keep_identity=true")
	return id
}

func (c *configurationContract) deleteAtTheEnd(t *testing.T, path string) {
	t.Cleanup(func() {
		if status := c.send(t, "DELETE", path, "").status; status != 200 && status != 404 {
			t.Errorf("HTTP %d for the deletion of something with %s in its name. Delete it in Subimage", status, c.suffix)
		}
	})
}

func (r configurationReply) wants(t *testing.T, status int, contentType, code, fields string) {
	t.Helper()
	answer, _ := r.body.(map[string]any)
	gotCode, _ := answer["error"].(string)
	if r.status != status || r.contentType != contentType || gotCode != code {
		t.Errorf("%s: got HTTP %d, %s, and the code %q, want HTTP %d, %s, and %q", r.request, r.status, r.contentType, gotCode, status, contentType, code)
	}
	if got := fieldsOf(r.body); got != fields {
		t.Errorf("%s: the fields are\n%s\nwant\n%s", r.request, got, fields)
	}
}

// has compares the fields in want. They hold what the test itself sent. If they
// differ, the message still has no value from the answer.
func (r configurationReply) has(t *testing.T, want string) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(want), &fields); err != nil {
		t.Fatal(err)
	}
	answer, _ := r.body.(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if !reflect.DeepEqual(answer[name], fields[name]) {
			t.Errorf("%s: HTTP %d, and %s, which is %s, isn't %v", r.request, r.status, name, fieldsOf(answer[name]), fields[name])
		}
	}
}

// fieldsOf returns the names of the fields and the types of their values, and never
// a value, because that can be the tenant's own data.
func fieldsOf(value any) string {
	switch value := value.(type) {
	case map[string]any:
		var fields []string
		for _, name := range slices.Sorted(maps.Keys(value)) {
			types := fieldsOf(value[name])
			// What is in a page belongs to the tenant, and so does the schedule that a
			// new configuration copies. The provider reads neither.
			if _, list := value[name].([]any); list && (name == "items" || name == "triggers") {
				types = "list"
			}
			fields = append(fields, name+":"+types)
		}
		return "{" + strings.Join(fields, " ") + "}"
	case []any:
		var items []string
		for _, item := range value {
			items = append(items, fieldsOf(item))
		}
		slices.Sort(items)
		return "[" + strings.Join(slices.Compact(items), " ") + "]"
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	}
	return "null"
}
