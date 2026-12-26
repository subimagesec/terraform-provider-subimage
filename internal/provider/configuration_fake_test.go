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
	"reflect"
	"regexp"
	"slices"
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
	creates        map[string]string // Configuration ID by Idempotency-Key.
	writes         []fakeWrite
	made           int
	planWarnings   []string
	applyWarnings  []string

	// Switches that a test sets.
	old             bool   // A version of Subimage without configurations.
	loseCreates     int    // How many answers to a create are lost.
	createStillRuns bool   // Each create works, and answers that an earlier try still runs.
	runsLeft        int    // How many deletes a run blocks.
	noRefresh       bool   // Terraform plans with -refresh=false.
	beforePatch     func() // Runs once, while the fake is locked.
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

type fakeWrite struct {
	method, path, query string
	body                map[string]any
}

type fakeRefusal struct {
	status        int
	code, message string
	fields        []map[string]any
}

type fakeType struct {
	form       string
	keys       []string
	computed   map[string]any
	slots      []string
	perCluster bool
	validate   func(map[string]any) (map[string]any, *fakeRefusal)
}

const rewritingType = "example.rewriting"

var fakeTypes = map[string]fakeType{
	// The form is the one that the API publishes.
	"kubernetes.self_managed": {
		form: `{"id": "kubernetes.self_managed", "state_schema": {"$defs": {"SelfManagedCluster": {"properties": {"name": {"description": "The cluster's name in Subimage.", "maxLength": 253, "minLength": 1, "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$", "title": "Name", "type": "string"}}, "required": ["name"], "title": "SelfManagedCluster", "type": "object"}}, "properties": {"clusters": {"items": {"$ref": "#/$defs/SelfManagedCluster"}, "title": "Clusters", "type": "array"}}, "title": "KubernetesSelfManagedState", "type": "object"},
			"settings_form": [{"name": "clusters", "title": "Clusters", "type": "list", "description": "", "required": false, "default": []}]}`,
		keys:       []string{"clusters"},
		perCluster: true,
		validate:   validateClusters,
	},
	// No single type of Subimage rewrites values in every way that one of them does,
	// so this one stands for the others.
	rewritingType: {
		form: `{"id": "example.rewriting", "state_schema": {"$defs": {"Filter": {"properties": {"name": {"type": "string"}, "strict": {"default": false, "type": "boolean"}}, "required": ["name"], "type": "object"}}, "properties": {
				"regions": {"items": {"type": "string"}, "type": "array"},
				"filters": {"items": {"$ref": "#/$defs/Filter"}, "type": "array"},
				"domain": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null},
				"limit": {"default": 100, "type": "integer"},
				"account_id": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null, "readOnly": true}}, "type": "object"},
			"settings_form": [
				{"name": "regions", "title": "", "type": "list", "description": "", "required": false, "default": []},
				{"name": "filters", "title": "", "type": "list", "description": "", "required": false, "default": []},
				{"name": "domain", "title": "", "type": "str", "description": "", "required": false, "default": null},
				{"name": "limit", "title": "", "type": "int", "description": "", "required": false, "default": 100}]}`,
		keys:     []string{"regions", "filters", "domain", "limit"},
		computed: map[string]any{"account_id": "123456789012"},
		slots:    []string{"read", "write"},
		validate: validateRewriting,
	},
}

func validateClusters(state map[string]any) (map[string]any, *fakeRefusal) {
	clusters, err := []any{}, (*fakeRefusal)(nil)
	seen := map[string]bool{}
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
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`).MatchString(name) {
			return nil, invalid("name: String should match pattern")
		}
		if seen[name] {
			err = invalid("clusters: " + name + " is listed twice")
			err.fields = []map[string]any{{"loc": []any{"clusters"}, "msg": name + " is listed twice"}}
			return nil, err
		}
		seen[name] = true
		clusters = append(clusters, map[string]any{"name": name})
	}
	return map[string]any{"clusters": clusters}, nil
}

// validateRewriting sorts a list, changes letter case, and fills in defaults.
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
			filled = append(filled, filter)
		}
		saved["filters"] = filled
	}
	if domain, ok := state["domain"].(string); ok {
		saved["domain"] = strings.ToLower(domain)
	}
	if limit, ok := state["limit"].(float64); ok {
		saved["limit"] = limit
	}
	return saved, nil
}

func invalid(message string) *fakeRefusal {
	return &fakeRefusal{status: 422, code: "invalid_input", message: message}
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
		creates:        map[string]string{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		fake.answer(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/api/", fake.serve)
	fake.Server = httptest.NewServer(mux)
	t.Cleanup(fake.Close)

	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "id")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")

	limit, poll := configurationRunLimit, configurationRunPoll
	configurationRunLimit, configurationRunPoll = 200*time.Millisecond, 10*time.Millisecond
	configurationTypes[rewritingType] = configurationType{}
	t.Cleanup(func() {
		configurationRunLimit, configurationRunPoll = limit, poll
		delete(configurationTypes, rewritingType)
	})
	return fake
}

func (f *configurationFake) answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		f.t.Error(err)
	}
}

func (f *configurationFake) refuse(w http.ResponseWriter, refusal *fakeRefusal) {
	body := map[string]any{"success": false, "error": refusal.code, "message": refusal.message}
	if refusal.fields != nil {
		body["details"] = map[string]any{"message": refusal.message, "validation_errors": refusal.fields}
	}
	f.answer(w, refusal.status, body)
}

func (f *configurationFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, fakeWrite{r.Method, r.URL.Path, r.URL.RawQuery, body})
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/configurations")
	// Subimage answers in plain text for a path that it doesn't have.
	if !ok || f.old {
		http.NotFound(w, r)
		return
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		f.answer(w, 200, map[string]any{"items": []any{}, "total_count": 0, "limit": 1, "offset": 0})
		return
	case id == "" && r.Method == http.MethodPost:
		f.create(w, r.Header.Get("Idempotency-Key"), body)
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
		if f.beforePatch != nil {
			f.beforePatch()
			f.beforePatch = nil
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
		delete(f.configurations, id)
		f.answer(w, 200, map[string]any{"success": true, "message": "Configuration deleted"})
	default:
		f.t.Errorf("the provider sent %s %s, which the fake doesn't have", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (f *configurationFake) create(w http.ResponseWriter, key string, body map[string]any) {
	if key == "" {
		f.t.Error("a create has no Idempotency-Key")
	}
	created := f.configurations[f.creates[key]]
	if created == nil {
		typeID, _ := body["type_id"].(string)
		if _, ok := fakeTypes[typeID]; !ok {
			f.refuse(w, &fakeRefusal{status: 422, code: "unknown_configuration_type", message: "unknown configuration type " + typeID})
			return
		}
		f.made++
		created = &fakeConfiguration{
			id: fmt.Sprintf("cfg_%d", f.made), typeID: typeID, enabled: true, revision: 0,
			state: map[string]any{}, bindings: map[string]string{}, outposts: map[string]string{},
		}
		body = maps.Clone(body) // The log of writes has the original.
		delete(body, "type_id")
		if refusal := f.patch(created, body); refusal != nil {
			f.refuse(w, refusal)
			return
		}
		f.configurations[created.id] = created
		f.creates[key] = created.id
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

// patch follows _change_configuration and _switch in the backend.
func (f *configurationFake) patch(current *fakeConfiguration, body map[string]any) *fakeRefusal {
	for key := range body {
		if !slices.Contains([]string{"enabled", "state", "bindings", "outpost_id", "target_outpost_ids", "expected_revision"}, key) {
			return &fakeRefusal{status: 422, code: "validation_error", message: key + " isn't a field"}
		}
	}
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

// complete is whether each cluster has an outpost. Only then can Subimage run it.
func (c *fakeConfiguration) complete() bool {
	names := clusterNames(c.state)
	return len(names) > 0 && len(c.outposts) == len(names)
}

func (f *configurationFake) view(current *fakeConfiguration) map[string]any {
	bindings := []any{}
	for _, slot := range slices.Sorted(maps.Keys(current.bindings)) {
		bindings = append(bindings, map[string]any{"slot": slot, "credential_id": current.bindings[slot]})
	}
	status, reasons, covered := "ready", []any{}, []any{}
	if fakeTypes[current.typeID].perCluster {
		if len(clusterNames(current.state)) == 0 {
			status = "incomplete"
			reasons = append(reasons, map[string]any{
				"code": "targets_empty", "subject": map[string]any{"kind": "field", "id": "targets"},
				"message": "This configuration has no targets.", "fix": "Add a cluster's outpost.",
			})
		}
		for _, cluster := range clusterNames(current.state) {
			if current.outposts[cluster] == "" {
				status = "incomplete"
				reasons = append(reasons, map[string]any{
					"code": "outpost_missing", "subject": map[string]any{"kind": "field", "id": cluster},
					"message": cluster + " has no outpost.", "fix": "Choose the outpost that reaches " + cluster + ".",
				})
			}
			// Of the configurations that are on and complete, the oldest keeps a cluster
			// that no run has read yet.
			for _, id := range slices.Sorted(maps.Keys(f.configurations)) {
				other := f.configurations[id]
				if other.enabled && other.complete() && slices.Contains(clusterNames(other.state), cluster) {
					if id != current.id {
						covered = append(covered, map[string]any{"target": cluster, "configuration_id": id})
					}
					break
				}
			}
		}
	}
	return map[string]any{
		"configuration_id": current.id, "type_id": current.typeID, "enabled": current.enabled,
		"revision": current.revision, "state": current.state, "bindings": bindings,
		"outpost_id": nil, "target_outpost_ids": current.outposts, "triggers": []any{},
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
func (f *configurationFake) change(body map[string]any) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, current := range f.configurations {
		if refusal := f.patch(current, body); refusal != nil {
			f.t.Fatal(refusal.message)
		}
	}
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

// takeWrites returns the requests that weren't reads since the last call.
func (f *configurationFake) takeWrites() []fakeWrite {
	f.mu.Lock()
	defer f.mu.Unlock()
	writes := f.writes
	f.writes = nil
	return writes
}

func (f *configurationFake) wantWrites(want ...fakeWrite) {
	f.t.Helper()
	got := f.takeWrites()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		f.t.Errorf("the provider sent\n%+v\nwant\n%+v", got, want)
	}
}
