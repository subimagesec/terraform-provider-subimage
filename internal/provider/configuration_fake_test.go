package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// configurationFake answers as the Subimage API does. It keeps state, and refuses
// what the real one refuses.
type configurationFake struct {
	*httptest.Server
	t *testing.T

	mu             sync.Mutex
	configurations map[string]*fakeConfiguration
	outposts       map[string]string // The cluster that each outpost reaches, by ID.
	credentials    map[string]bool
	creates        map[string]fakeCreate // By Idempotency-Key.
	createsSent    int
	made           int
	planWarnings   []string
	applyWarnings  []string

	// Switches that a test sets.
	old             bool   // A version of Subimage without configurations.
	loseCreates     int    // How many answers to a create are lost.
	createStillRuns bool   // Each create works, and answers that an earlier try still runs.
	runsLeft        int    // How many deletes a run blocks.
	noRefresh       bool   // Terraform plans with -refresh=false.
	afterDelete     func() // Runs once, after a run blocks a delete, while the fake is locked.
}

type fakeConfiguration struct {
	id, typeID string
	enabled    bool
	revision   int
	state      map[string]any
	bindings   map[string]string
	outposts   map[string]string
}

type fakeCreate struct{ body, configurationID string }

type fakeRefusal struct {
	status        int
	code, message string
	details       map[string]any
}

type fakeType struct {
	form       string
	keys       []string
	computed   map[string]any
	slots      []string
	perCluster bool
	validate   func(map[string]any) (map[string]any, *fakeRefusal)
	// targets returns what a configuration reads. A type without it always has some.
	targets    func(state map[string]any) []string
	targetsFix string
	// permission is what the credential in the slot has to grant.
	permission string
}

const rewritingType = "example.rewriting"

var fakeTypes = map[string]fakeType{
	// The form is the one that the API publishes, and so is the next one.
	"kubernetes.self_managed": {
		form: `{"id": "kubernetes.self_managed", "state_schema": {"$defs": {"SelfManagedCluster": {"properties": {"name": {"description": "The cluster's name in Subimage: the name of the outpost running inside it. Letters, numbers, dots, underscores and hyphens.", "examples": ["prod-cluster"], "maxLength": 253, "minLength": 1, "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$", "title": "Name", "type": "string"}}, "required": ["name"], "title": "SelfManagedCluster", "type": "object"}}, "properties": {"clusters": {"description": "The clusters to ingest, each through the outpost running inside it.", "items": {"$ref": "#/$defs/SelfManagedCluster"}, "title": "Clusters", "type": "array"}}, "title": "KubernetesSelfManagedState", "type": "object"},
			"settings_form": [{"name": "clusters", "title": "Clusters", "type": "list", "description": "The clusters to ingest, each through the outpost running inside it.", "required": false, "default": [], "options": null, "placeholder": null}]}`,
		keys:       []string{"clusters"},
		perCluster: true,
		validate:   validateClusters,
		targets:    clusterNames,
		targetsFix: "Add a cluster's outpost.",
	},
	// The API publishes more options for the resources and the regions.
	"aws.accounts": {
		form: `{"id": "aws.accounts", "state_schema": {"properties": {"scan_all_active_organization_accounts": {"default": false, "description": "Scan every ACTIVE account the bound credential's management accounts list, discovered on each run.", "title": "Scan all active organization accounts", "type": "boolean"}, "account_ids": {"description": "AWS account IDs to scan. Leave empty when every active organization account is scanned.", "examples": ["123456789012"], "items": {"type": "string"}, "title": "Account IDs", "type": "array"}, "resource_functions": {"anyOf": [{"items": {"type": "string"}, "type": "array"}, {"type": "null"}], "default": null, "description": "Select which AWS resources to sync. If not specified, all resources are synced.", "options": ["iam", "kms", "s3", "ec2:instance"], "title": "Resource functions"}, "cloudtrail_management_events_lookback_hours": {"default": 24, "description": "Lookback hours for CloudTrail management events.", "title": "CloudTrail management events lookback hours", "type": "integer"}, "inspector_ecr_in_use_days": {"default": 0, "description": "Sync Amazon Inspector findings only on ECR images that ECS or EKS ran in this many days. Enter 0 to sync findings on every image.", "title": "Inspector ECR in use days", "type": "integer"}, "best_effort_mode": {"default": false, "description": "Continue syncing other accounts when one fails and aggregate errors.", "title": "Best effort mode", "type": "boolean"}, "regions": {"anyOf": [{"items": {"type": "string"}, "type": "array"}, {"type": "null"}], "default": null, "description": "Leave empty (recommended) to sync every region enabled in each account. Limit regions only when a service control policy denies every other region in every scanned account.", "options": ["eu-west-1", "us-east-1", "us-west-2"], "title": "Regions"}, "regions_enforced_by_scp": {"default": false, "description": "Confirm that a service control policy denies every region not selected in regions, in every scanned account.", "title": "Regions enforced by SCP", "type": "boolean"}}, "title": "AwsAccountsState", "type": "object"},
			"settings_form": [{"name": "scan_all_active_organization_accounts", "title": "Scan all active organization accounts", "type": "bool", "description": "Scan every ACTIVE account the bound credential's management accounts list, discovered on each run.", "required": false, "default": false, "options": null, "placeholder": null}, {"name": "account_ids", "title": "Account IDs", "type": "list", "description": "AWS account IDs to scan. Leave empty when every active organization account is scanned.", "required": false, "default": [], "options": null, "placeholder": "123456789012"}, {"name": "resource_functions", "title": "Resource functions", "type": "list", "description": "Select which AWS resources to sync. If not specified, all resources are synced.", "required": false, "default": null, "options": ["iam", "kms", "s3", "ec2:instance"], "placeholder": null}, {"name": "cloudtrail_management_events_lookback_hours", "title": "CloudTrail management events lookback hours", "type": "int", "description": "Lookback hours for CloudTrail management events.", "required": false, "default": 24, "options": null, "placeholder": null}, {"name": "inspector_ecr_in_use_days", "title": "Inspector ECR in use days", "type": "int", "description": "Sync Amazon Inspector findings only on ECR images that ECS or EKS ran in this many days. Enter 0 to sync findings on every image.", "required": false, "default": 0, "options": null, "placeholder": null}, {"name": "best_effort_mode", "title": "Best effort mode", "type": "bool", "description": "Continue syncing other accounts when one fails and aggregate errors.", "required": false, "default": false, "options": null, "placeholder": null}, {"name": "regions", "title": "Regions", "type": "list", "description": "Leave empty (recommended) to sync every region enabled in each account. Limit regions only when a service control policy denies every other region in every scanned account.", "required": false, "default": null, "options": ["eu-west-1", "us-east-1", "us-west-2"], "placeholder": null}, {"name": "regions_enforced_by_scp", "title": "Regions enforced by SCP", "type": "bool", "description": "Confirm that a service control policy denies every region not selected in regions, in every scanned account.", "required": false, "default": false, "options": null, "placeholder": null}]}`,
		keys:       []string{"scan_all_active_organization_accounts", "account_ids", "resource_functions", "cloudtrail_management_events_lookback_hours", "inspector_ecr_in_use_days", "best_effort_mode", "regions", "regions_enforced_by_scp"},
		slots:      []string{"read"},
		permission: "aws.assume.scan",
		validate:   validateAccounts,
		// Subimage finds the accounts of an organization with the credential, and the
		// fake's credentials have none.
		targets:    func(state map[string]any) []string { return textsOf(state["account_ids"]) },
		targetsFix: "List the accounts to scan. To scan the organization, verify the bound credential again so Subimage lists its accounts.",
	},
	// The provider doesn't support this type yet. It's here because the contract test
	// needs a real type that has a default and a credential slot.
	"tenable.tenant": {
		form: `{"id": "tenable.tenant", "state_schema": {"properties": {"tenant_id": {"default": "", "description": "Optional stable Tenable tenant identifier; defaults to the API host", "examples": ["cloud.tenable.com"], "title": "Tenant ID", "type": "string"}, "findings_lookback_days": {"default": 180, "description": "Days of findings (by last seen time) each sync exports", "examples": [180], "minimum": 1, "title": "Findings lookback days", "type": "integer"}}, "title": "TenableTenantState", "type": "object"},
			"settings_form": [{"name": "tenant_id", "title": "Tenant ID", "type": "str", "description": "Optional stable Tenable tenant identifier; defaults to the API host", "required": false, "default": "", "options": null, "placeholder": "cloud.tenable.com"}, {"name": "findings_lookback_days", "title": "Findings lookback days", "type": "int", "description": "Days of findings (by last seen time) each sync exports", "required": false, "default": 180, "options": null, "placeholder": "180"}]}`,
		keys:       []string{"tenant_id", "findings_lookback_days"},
		slots:      []string{"read"},
		permission: "tenable.read",
		validate:   validateTenable,
	},
	// No single type of Subimage rewrites values in every way that one of them does,
	// so this one stands for the others.
	rewritingType: {
		form: `{"id": "example.rewriting", "state_schema": {"$defs": {"Filter": {"properties": {"name": {"type": "string"}, "strict": {"default": false, "type": "boolean"}}, "required": ["name"], "type": "object"}}, "properties": {
				"regions": {"items": {"type": "string"}, "type": "array"},
				"filters": {"items": {"$ref": "#/$defs/Filter"}, "type": "array"},
				"domain": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null},
				"limit": {"default": 100, "type": "number"},
				"account_id": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null, "readOnly": true}}, "type": "object"},
			"settings_form": [
				{"name": "regions", "title": "", "type": "list", "description": "", "required": false, "default": []},
				{"name": "filters", "title": "", "type": "list", "description": "", "required": false, "default": []},
				{"name": "domain", "title": "", "type": "str", "description": "", "required": false, "default": null},
				{"name": "limit", "title": "", "type": "int", "description": "", "required": false, "default": 100}]}`,
		keys:       []string{"regions", "filters", "domain", "limit"},
		computed:   map[string]any{"account_id": "123456789012"},
		slots:      []string{"read", "write"},
		permission: "example.access",
		validate:   validateRewriting,
	},
}

func validateClusters(state map[string]any) (map[string]any, *fakeRefusal) {
	clusters, seen := []any{}, map[string]bool{}
	list, _ := state["clusters"].([]any)
	for i, item := range list {
		cluster, _ := item.(map[string]any)
		for key := range cluster {
			if key != "name" {
				return nil, invalid(fmt.Sprintf("Unknown settings: clusters.%d.%s. This type has: clusters.", i, key))
			}
		}
		name, _ := cluster["name"].(string)
		name = strings.TrimSpace(name)
		if len(name) > 253 {
			return nil, invalidValue("string_too_long", "String should have at most 253 characters", "clusters", i, "name")
		}
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`).MatchString(name) {
			return nil, invalidValue("string_pattern_mismatch", "String should match pattern '^[A-Za-z0-9][A-Za-z0-9._-]*$'", "clusters", i, "name")
		}
		if seen[name] {
			return nil, invalidValue("value_error", name+" is listed twice", "clusters")
		}
		seen[name] = true
		clusters = append(clusters, map[string]any{"name": name})
	}
	return map[string]any{"clusters": clusters}, nil
}

func textsOf(list any) []string {
	texts := []string{}
	items, _ := list.([]any)
	for _, item := range items {
		texts = append(texts, item.(string))
	}
	return texts
}

// trimmed removes the spaces around each text, and the texts that repeat.
func trimmed(list any) []any {
	unique := []any{}
	for _, text := range textsOf(list) {
		if text := strings.TrimSpace(text); !slices.Contains(unique, any(text)) {
			unique = append(unique, text)
		}
	}
	return unique
}

func validateAccounts(state map[string]any) (map[string]any, *fakeRefusal) {
	saved := map[string]any{
		"scan_all_active_organization_accounts": false, "account_ids": []any{}, "resource_functions": nil,
		"cloudtrail_management_events_lookback_hours": 24.0, "inspector_ecr_in_use_days": 0.0, "best_effort_mode": false,
		"regions": nil, "regions_enforced_by_scp": false,
	}
	maps.Copy(saved, state)
	accounts := trimmed(saved["account_ids"])
	for _, account := range accounts {
		if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(account.(string)) {
			return nil, invalidValue("value_error", fmt.Sprintf("Invalid AWS account ID '%s': must be exactly 12 digits", account), "account_ids")
		}
	}
	saved["account_ids"] = accounts
	if days := saved["inspector_ecr_in_use_days"]; days == 1.0 {
		return nil, invalidValue("value_error", "Enter 0 to sync every image, or at least 2 days.", "inspector_ecr_in_use_days")
	}
	regions := trimmed(saved["regions"])
	for _, region := range regions {
		if !slices.Contains([]any{"eu-west-1", "us-east-1", "us-west-2"}, region) {
			return nil, invalidValue("value_error", fmt.Sprintf("Subimage syncs only commercial AWS regions, so it can't sync %s.", region), "regions")
		}
	}
	saved["regions"] = regions
	if len(regions) == 0 {
		saved["regions"], saved["regions_enforced_by_scp"] = nil, false
	} else if saved["regions_enforced_by_scp"] != true {
		return nil, invalidValue("value_error", "Subimage doesn't sync regional resources in a region left out of regions. Confirm only when a service control policy denies every other region in every scanned account.", "regions_enforced_by_scp")
	}
	if saved["scan_all_active_organization_accounts"] == true && len(accounts) > 0 {
		refusal := invalidValue("value_error", "account_ids must be empty when every active organization account is scanned", "unknown")
		refusal.details["validation_errors"].([]any)[0].(map[string]any)["loc"] = []any{}
		return nil, refusal
	}
	return saved, nil
}

func validateTenable(state map[string]any) (map[string]any, *fakeRefusal) {
	saved := map[string]any{"tenant_id": "", "findings_lookback_days": 180.0}
	if id, ok := state["tenant_id"].(string); ok {
		saved["tenant_id"] = strings.TrimSpace(id)
	}
	if days, ok := state["findings_lookback_days"]; ok {
		number, refusal := atLeast(1, "findings_lookback_days", days)
		if refusal != nil {
			return nil, refusal
		}
		saved["findings_lookback_days"] = number
	}
	return saved, nil
}

// validateRewriting sorts a list, changes letter case, and fills in defaults. It also
// takes a number or a boolean as text.
func validateRewriting(state map[string]any) (map[string]any, *fakeRefusal) {
	saved := map[string]any{"regions": []any{}, "filters": []any{}, "domain": nil, "limit": 100.0}
	if regions, ok := state["regions"].([]any); ok {
		names := []string{}
		for _, region := range regions {
			names = append(names, strings.ToLower(region.(string)))
		}
		slices.Sort(names)
		sorted := []any{}
		for _, name := range slices.Compact(names) {
			sorted = append(sorted, name)
		}
		saved["regions"] = sorted
	}
	if filters, ok := state["filters"].([]any); ok {
		filled := []any{}
		for _, item := range filters {
			filter := map[string]any{"strict": false}
			maps.Copy(filter, item.(map[string]any))
			if filter["strict"] == "true" {
				filter["strict"] = true
			}
			filled = append(filled, filter)
		}
		saved["filters"] = filled
	}
	if domain, ok := state["domain"].(string); ok {
		saved["domain"] = strings.ToLower(domain)
	}
	if limit, ok := state["limit"]; ok {
		number, refusal := atLeast(0, "limit", limit)
		if refusal != nil {
			return nil, refusal
		}
		saved["limit"] = number
	}
	return saved, nil
}

// atLeast returns a number, which can also be written as text.
func atLeast(least float64, name string, value any) (float64, *fakeRefusal) {
	number, err := strconv.ParseFloat(fmt.Sprint(value), 64)
	if err != nil {
		return 0, invalidValue("int_parsing", "Input should be a valid integer, unable to parse string as an integer", name)
	}
	if number < least {
		return 0, invalidValue("greater_than_equal", fmt.Sprintf("Input should be greater than or equal to %.0f", least), name)
	}
	return number, nil
}

func invalid(message string) *fakeRefusal {
	return &fakeRefusal{status: 422, code: "invalid_input", message: message}
}

// invalidValue is a refusal by the type itself, which names the value.
func invalidValue(kind, message string, path ...any) *fakeRefusal {
	refusal := invalid(fmt.Sprintf("%v: %s", path[len(path)-1], message))
	refusal.details = map[string]any{"message": refusal.message, "validation_errors": []any{
		map[string]any{"type": kind, "loc": path, "msg": message, "url": "https://errors.pydantic.dev/2/v/" + kind},
	}}
	return refusal
}

// invalidBody is a refusal of the request, before Subimage looks at the type.
func invalidBody(kind, message string, path ...any) *fakeRefusal {
	return &fakeRefusal{status: 422, code: "invalid_input", message: "Request validation failed", details: map[string]any{
		"errors": []any{map[string]any{"type": kind, "loc": path, "msg": message}},
	}}
}

var notFound = &fakeRefusal{status: 404, code: "not_found", message: "Configuration not found"}

// newConfigurationFake also points the provider at the fake, and turns on the type
// that rewrites its settings.
func newConfigurationFake(t *testing.T) *configurationFake {
	t.Helper()
	fake := &configurationFake{
		t:              t,
		configurations: map[string]*fakeConfiguration{},
		outposts:       map[string]string{},
		credentials:    map[string]bool{},
		creates:        map[string]fakeCreate{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		fake.answer(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/api/", fake.serve)
	fake.Server = httptest.NewServer(mux)
	t.Cleanup(fake.Close)

	fake.use()

	limit, poll := configurationRunLimit, configurationRunPoll
	configurationRunLimit, configurationRunPoll = 200*time.Millisecond, 10*time.Millisecond
	configurationTypes[rewritingType] = configurationType{}
	t.Cleanup(func() {
		configurationRunLimit, configurationRunPoll = limit, poll
		delete(configurationTypes, rewritingType)
	})
	return fake
}

// use points the provider at this fake.
func (f *configurationFake) use() {
	f.t.Setenv("SUBIMAGE_ENDPOINT", f.URL)
	f.t.Setenv("SUBIMAGE_TOKEN_URL", f.URL+"/oauth2/token")
	f.t.Setenv("SUBIMAGE_CLIENT_ID", "id")
	f.t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
}

func (f *configurationFake) answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		f.t.Error(err)
	}
}

func (f *configurationFake) refuse(w http.ResponseWriter, refusal *fakeRefusal) {
	f.answer(w, refusal.status, map[string]any{"success": false, "error": refusal.code, "message": refusal.message, "details": refusal.details})
}

func (f *configurationFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/configurations")
	// Subimage answers in plain text for a path that it doesn't have.
	if !ok || f.old {
		http.NotFound(w, r)
		return
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		items := []any{}
		for _, id := range slices.Sorted(maps.Keys(f.configurations)) {
			items = append(items, f.view(f.configurations[id]))
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		page := items[min(offset, len(items)):min(offset+limit, len(items))]
		f.answer(w, 200, map[string]any{"items": page, "total_count": len(items), "limit": limit, "offset": offset})
		return
	case id == "" && r.Method == http.MethodPost:
		f.create(w, r.Header.Get("Idempotency-Key"), string(raw), body)
		return
	case id == "outposts":
		f.serveOutpost(w, r, action, body)
		return
	case id == "types":
		typeID, _ := strings.CutSuffix(action, "/form")
		if published, ok := fakeTypes[typeID]; ok {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.Copy(w, bytes.NewBufferString(published.form))
			return
		}
		f.refuse(w, &fakeRefusal{status: 404, code: "not_found", message: "unknown configuration type " + typeID})
		return
	}

	current := f.configurations[id]
	if current == nil {
		f.refuse(w, notFound)
		return
	}
	switch {
	case r.Method == http.MethodGet && action == "":
		f.answer(w, 200, f.view(current))
	case r.Method == http.MethodPatch && action == "":
		for field := range body {
			if !slices.Contains([]string{"enabled", "state", "bindings", "outpost_id", "target_outpost_ids", "expected_revision"}, field) {
				f.refuse(w, invalidBody("extra_forbidden", "Extra inputs are not permitted", "body", field))
				return
			}
		}
		if refusal := f.patch(current, body); refusal != nil {
			f.refuse(w, refusal)
			return
		}
		f.answer(w, 200, f.view(current))
	case r.Method == http.MethodDelete && action == "":
		if f.runsLeft != 0 {
			f.runsLeft--
			if f.afterDelete != nil {
				f.afterDelete()
				f.afterDelete = nil
			}
			f.refuse(w, &fakeRefusal{status: 409, code: "run_active", message: "the configuration has a queued or running run"})
			return
		}
		if r.URL.Query().Get("delete_orphaned_credentials") == "true" {
			for _, credential := range current.bindings {
				delete(f.credentials, credential)
			}
		}
		delete(f.configurations, id)
		f.answer(w, 200, map[string]any{"success": true, "error": nil, "message": "Configuration deleted"})
	default:
		f.t.Errorf("the provider sent %s %s, which the fake doesn't have", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

// serveOutpost has only what the contract test needs to make an outpost. The
// provider's configurations send none of these requests.
func (f *configurationFake) serveOutpost(w http.ResponseWriter, r *http.Request, id string, body map[string]any) {
	switch r.Method {
	case http.MethodPost:
		target, _ := body["target"].(map[string]any)
		cluster, _ := target["name"].(string)
		f.outposts["outpost-"+cluster] = cluster
		f.answer(w, 201, map[string]any{"outpost_id": "outpost-" + cluster})
	case http.MethodDelete:
		delete(f.outposts, id)
		f.answer(w, 200, map[string]any{"success": true, "error": nil, "message": "Outpost deleted"})
	default:
		http.NotFound(w, r)
	}
}

func (f *configurationFake) create(w http.ResponseWriter, key, raw string, body map[string]any) {
	f.createsSent++
	if key == "" {
		f.t.Error("a create has no Idempotency-Key")
	}
	first, repeated := f.creates[key]
	if repeated && first.body != raw {
		f.refuse(w, &fakeRefusal{status: 422, code: "idempotency_key_reused", message: "This Idempotency-Key was used for a different request."})
		return
	}
	created := f.configurations[first.configurationID]
	if repeated && created == nil {
		f.refuse(w, &fakeRefusal{status: 409, code: "idempotency_item_missing", message: "This Idempotency-Key was used, but its item doesn't exist."})
		return
	}
	if !repeated {
		typeID, ok := body["type_id"].(string)
		if !ok {
			f.refuse(w, invalidBody("missing", "Field required", "body", "type_id"))
			return
		}
		for field := range body {
			if !slices.Contains([]string{"type_id", "enabled", "state", "bindings", "outpost_id", "target_outpost_ids"}, field) {
				f.refuse(w, invalidBody("extra_forbidden", "Extra inputs are not permitted", "body", field))
				return
			}
		}
		if _, ok := fakeTypes[typeID]; !ok {
			f.refuse(w, &fakeRefusal{status: 422, code: "unknown_configuration_type", message: "unknown configuration type " + typeID})
			return
		}
		f.made++
		created = &fakeConfiguration{
			id: fmt.Sprintf("cfg_%d", f.made), typeID: typeID, enabled: true, revision: 0,
			state: map[string]any{}, bindings: map[string]string{}, outposts: map[string]string{},
		}
		if refusal := f.patch(created, body); refusal != nil {
			f.refuse(w, refusal)
			return
		}
		f.configurations[created.id] = created
		f.creates[key] = fakeCreate{raw, created.id}
	}
	if f.createStillRuns {
		// The client doesn't wait this long, so the test doesn't either.
		w.Header().Set("Retry-After", "3600")
		f.refuse(w, &fakeRefusal{status: 409, code: "idempotency_key_in_use", message: "a request with this Idempotency-Key is still running"})
		return
	}
	if f.loseCreates > 0 {
		f.loseCreates--
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			f.t.Error(err)
			return
		}
		_ = connection.Close()
		return
	}
	f.answer(w, 201, f.view(created))
}

// patch checks a change in the same order as Subimage, because the first problem
// decides the answer.
func (f *configurationFake) patch(current *fakeConfiguration, body map[string]any) *fakeRefusal {
	if expected, ok := body["expected_revision"].(float64); ok && int(expected) != current.revision {
		return &fakeRefusal{status: 409, code: "configuration_changed", message: "This configuration changed since you read it. Read it again, then retry."}
	}
	kind := fakeTypes[current.typeID]
	enabled := current.enabled
	if value, ok := body["enabled"].(bool); ok {
		enabled = value
	}

	merged := maps.Clone(current.state)
	changes, _ := body["state"].(map[string]any)
	list, _ := body["bindings"].([]any)
	sent, given := body["target_outpost_ids"]
	// Without settings, this only turns the configuration on or off.
	if current.revision > 0 && len(changes) == 0 && len(list) == 0 && !given {
		if enabled != current.enabled {
			current.enabled = enabled
			current.revision++
		}
		return nil
	}
	for name, value := range changes {
		if !slices.Contains(kind.keys, name) {
			return invalid(fmt.Sprintf("Unknown settings: %s. This type has: %s.", name, strings.Join(kind.keys, ", ")))
		}
		merged[name] = value
		if value == nil {
			delete(merged, name)
		}
	}
	state, refusal := kind.validate(merged)
	if refusal != nil {
		return refusal
	}
	maps.Copy(state, kind.computed)

	bindings := maps.Clone(current.bindings)
	for _, item := range list {
		binding, _ := item.(map[string]any)
		slot, _ := binding["slot"].(string)
		if !slices.Contains(kind.slots, slot) {
			return invalid(current.typeID + " has no slot " + slot)
		}
		id, bound := binding["credential_id"].(string)
		if bound && !f.credentials[id] {
			return &fakeRefusal{status: 404, code: "not_found", message: "Credential not found"}
		}
		bindings[slot] = id
		if !bound {
			delete(bindings, slot)
		}
	}

	outposts := maps.Clone(current.outposts)
	if kind.perCluster {
		names := clusterNames(state)
		if given {
			outposts = map[string]string{}
			wanted, _ := sent.(map[string]any)
			for cluster, id := range wanted {
				if !slices.Contains(names, cluster) {
					return &fakeRefusal{status: 422, code: "outpost_not_accepted", message: cluster + " is not a target of this configuration"}
				}
				reaches, exists := f.outposts[id.(string)]
				if !exists {
					return &fakeRefusal{status: 404, code: "not_found", message: "Outpost not found"}
				}
				if reaches != cluster {
					return &fakeRefusal{status: 422, code: "outpost_target_mismatch", message: fmt.Sprintf("outpost %s reaches %s, not %s", id, reaches, cluster)}
				}
				outposts[cluster] = id.(string)
			}
		} else {
			maps.DeleteFunc(outposts, func(cluster, _ string) bool { return !slices.Contains(names, cluster) })
		}
	} else if wanted, _ := sent.(map[string]any); len(wanted) > 0 {
		return &fakeRefusal{status: 422, code: "outpost_not_accepted", message: current.typeID + " has no outpost per cluster"}
	} else if given {
		outposts = map[string]string{}
	}

	current.enabled, current.state, current.bindings, current.outposts = enabled, state, bindings, outposts
	current.revision++
	return nil
}

func clusterNames(state map[string]any) []string {
	names := []string{}
	clusters, _ := state["clusters"].([]any)
	for _, cluster := range clusters {
		names = append(names, cluster.(map[string]any)["name"].(string))
	}
	return names
}

func (c *fakeConfiguration) targets() []string {
	if targets := fakeTypes[c.typeID].targets; targets != nil {
		return targets(c.state)
	}
	return nil
}

// complete is whether Subimage can run it: each cluster has an outpost, and each
// slot has a credential.
func (c *fakeConfiguration) complete() bool {
	kind, targets := fakeTypes[c.typeID], c.targets()
	return len(targets) > 0 && (!kind.perCluster || len(c.outposts) == len(targets)) && len(c.bindings) == len(kind.slots)
}

func (f *configurationFake) view(current *fakeConfiguration) map[string]any {
	bindings := []any{}
	for _, slot := range slices.Sorted(maps.Keys(current.bindings)) {
		bindings = append(bindings, map[string]any{"slot": slot, "credential_id": current.bindings[slot]})
	}
	status, reasons, covered := "ready", []any{}, []any{}
	kind, targets := fakeTypes[current.typeID], current.targets()
	if kind.targets != nil && len(targets) == 0 {
		status = "incomplete"
		reasons = append(reasons, map[string]any{
			"code": "targets_empty", "subject": map[string]any{"kind": "field", "id": "targets"},
			"message": "This configuration has no targets.", "fix": kind.targetsFix,
		})
	}
	for _, target := range targets {
		if kind.perCluster && current.outposts[target] == "" {
			status = "incomplete"
			reasons = append(reasons, map[string]any{
				"code": "outpost_missing", "subject": map[string]any{"kind": "field", "id": target},
				"message": target + " has no outpost.", "fix": "Choose the outpost that reaches " + target + ".",
			})
		}
		// Of the configurations that are on and complete, the oldest keeps a target
		// that no run has read yet.
		for _, id := range slices.Sorted(maps.Keys(f.configurations)) {
			other := f.configurations[id]
			if other.typeID == current.typeID && other.enabled && other.complete() && slices.Contains(other.targets(), target) {
				if id != current.id {
					covered = append(covered, map[string]any{"target": target, "configuration_id": id})
				}
				break
			}
		}
	}
	for _, slot := range kind.slots {
		if current.bindings[slot] == "" {
			status = "incomplete"
			reasons = append(reasons, map[string]any{
				"code": "slot_unbound", "subject": map[string]any{"kind": "slot", "id": slot},
				"message": slot + " is not bound.", "fix": "Bind a credential that grants " + kind.permission + ".",
			})
		}
	}
	return map[string]any{
		"configuration_id": current.id, "type_id": current.typeID, "enabled": current.enabled,
		"revision": current.revision, "state": current.state, "bindings": bindings,
		"outpost_id": nil, "target_outpost_ids": current.outposts,
		"triggers": []any{map[string]any{
			"trigger_id": "trg_" + current.id, "type_id": "batch", "display": "Daily at 00:00 UTC",
			"settings": map[string]any{"cadence": map[string]any{"mode": "daily", "time_utc": "00:00"}},
		}},
		"readiness":         map[string]any{"status": status, "reasons": reasons, "warnings": []any{}},
		"covered_elsewhere": covered,
		"created_at":        "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
	}
}

// configurationServer keeps the warnings that Terraform prints, because the test
// framework doesn't show them.
type configurationServer struct {
	tfprotov6.ProviderServer
	fake *configurationFake
}

func (s configurationServer) PlanResourceChange(ctx context.Context, request *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	response, err := s.ProviderServer.PlanResourceChange(ctx, request)
	if response != nil {
		s.fake.keepWarnings(&s.fake.planWarnings, response.Diagnostics)
	}
	return response, err
}

func (s configurationServer) ApplyResourceChange(ctx context.Context, request *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	response, err := s.ProviderServer.ApplyResourceChange(ctx, request)
	if response != nil {
		s.fake.keepWarnings(&s.fake.applyWarnings, response.Diagnostics)
	}
	return response, err
}

func (f *configurationFake) keepWarnings(kept *[]string, diagnostics []*tfprotov6.Diagnostic) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == tfprotov6.DiagnosticSeverityWarning {
			*kept = append(*kept, diagnostic.Detail)
		}
	}
}

// takeWarnings returns the warnings since the last call, as one text.
func (f *configurationFake) takeWarnings(kept *[]string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	text := strings.Join(*kept, "\n")
	*kept = nil
	return text
}

// change edits the only configuration as somebody in the UI would.
func (f *configurationFake) change(body string) {
	f.t.Helper()
	current := f.only()
	f.mu.Lock()
	defer f.mu.Unlock()
	var changes map[string]any
	if err := json.Unmarshal([]byte(body), &changes); err != nil {
		f.t.Fatal(err)
	}
	if refusal := f.patch(current, changes); refusal != nil {
		f.t.Fatal(refusal.message)
	}
}

// deleteAll deletes the configurations as somebody in the UI would.
func (f *configurationFake) deleteAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.configurations)
}

func (f *configurationFake) only() *fakeConfiguration {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.configurations) != 1 {
		f.t.Fatalf("there are %d configurations, want 1", len(f.configurations))
	}
	for _, current := range f.configurations {
		return current
	}
	return nil
}
