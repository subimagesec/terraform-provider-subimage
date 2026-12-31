package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

type outpostJSON = map[string]any

// outpostAPI is a tenant in memory. It accepts and refuses what the Subimage API
// does, with the same codes.
type outpostAPI struct {
	*httptest.Server

	mu         sync.Mutex
	made       int
	identities map[string]outpostJSON
	outposts   map[string]outpostJSON
	// deletedIdentities has the IDs that Subimage still accepts a delete for.
	deletedIdentities map[string]bool
	// usedBy has the configuration that uses each outpost.
	usedBy map[string]string
	keys   map[string]*outpostKey
	// creates counts the items that exist because of a POST, and not the POSTs.
	creates int

	// old is a tenant whose version of Subimage has none of these paths.
	old bool
	// ignoresKeep is a tenant whose version of Subimage doesn't know keep_identity.
	ignoresKeep bool
	// afterDelete runs once, after an outpost has been deleted.
	afterDelete func()
	// issuerDown makes the issuer's discovery document unreachable.
	issuerDown bool
	// broken makes each item unreadable, and leaves the lists alone.
	broken bool
	// beforeUpdate runs once, between Terraform's plan and its change to an outpost.
	beforeUpdate func()
	// loseAnswer drops the connection once, after a create or a delete has been saved.
	loseAnswer bool
	// accepted is a path that answers a success with a status that the API doesn't have.
	accepted string
	// failCreate answers a create with a failure once, after it has been saved.
	failCreate bool
}

type outpostKey struct {
	body, id string
	failed   bool
}

type outpostRefusal struct {
	status        int
	code, message string
}

func newOutpostAPI(t *testing.T) *outpostAPI {
	t.Helper()
	fake := &outpostAPI{
		identities: map[string]outpostJSON{}, outposts: map[string]outpostJSON{}, deletedIdentities: map[string]bool{},
		usedBy: map[string]string{}, keys: map[string]*outpostKey{},
	}
	mux := http.NewServeMux()
	// Subimage answers in plain text for a path or a method that it doesn't have.
	mux.HandleFunc("/", http.NotFound)
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		outpostAnswer(w, 200, outpostJSON{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("GET /api/outposts/identities", fake.handle(func(*http.Request, outpostJSON) (int, any) {
		// identities is the deprecated name of items.
		sorted := outpostSorted(fake.identities, "name")
		return 200, outpostJSON{"items": sorted, "identities": sorted}
	}))
	mux.HandleFunc("POST /api/outposts/identities", fake.create(fake.identities, fake.createIdentity))
	mux.HandleFunc("GET /api/outposts/identities/{id}", fake.handle(func(request *http.Request, _ outpostJSON) (int, any) {
		if identity := fake.identities[request.PathValue("id")]; identity != nil {
			return 200, identity
		}
		return outpostRefuse(404, "outpost_identity_not_found", "Outpost identity not found")
	}))
	mux.HandleFunc("DELETE /api/outposts/identities/{id}", fake.handle(func(request *http.Request, _ outpostJSON) (int, any) {
		id := request.PathValue("id")
		// A second delete answers like the first one, although a read finds nothing.
		if fake.identities[id] == nil && !fake.deletedIdentities[id] {
			return outpostRefuse(404, "outpost_identity_not_found", "Outpost identity not found")
		}
		fake.deleteIdentity(id)
		if fake.loseAnswer {
			fake.loseAnswer = false
			return 0, nil
		}
		return 200, outpostJSON{"success": true, "error": nil, "message": "Outpost identity deleted"}
	}))
	// The contract test makes a configuration that uses an outpost.
	mux.HandleFunc("POST /api/configurations", fake.handle(func(_ *http.Request, body outpostJSON) (int, any) {
		fake.made++
		id := fmt.Sprintf("configuration-%d", fake.made)
		fake.usedBy[body["outpost_id"].(string)] = id
		return 201, outpostJSON{"configuration_id": id, "outpost_id": body["outpost_id"]}
	}))
	mux.HandleFunc("DELETE /api/configurations/{id}", fake.handle(func(request *http.Request, _ outpostJSON) (int, any) {
		maps.DeleteFunc(fake.usedBy, func(_, configuration string) bool { return configuration == request.PathValue("id") })
		return 200, outpostJSON{"success": true, "error": nil, "message": "Configuration deleted"}
	}))
	mux.HandleFunc("GET /api/configurations/outposts/setup", fake.handle(func(*http.Request, outpostJSON) (int, any) {
		return 200, outpostJSON{"tenant_id": "example", "environment": "prod", "proxy_target": nil}
	}))
	mux.HandleFunc("GET /api/configurations/outposts", fake.handle(func(*http.Request, outpostJSON) (int, any) {
		return 200, outpostJSON{"items": outpostSorted(fake.outposts, "hostname"), "total_count": len(fake.outposts), "limit": 100, "offset": 0}
	}))
	mux.HandleFunc("POST /api/configurations/outposts", fake.create(fake.outposts, fake.createOutpost))
	mux.HandleFunc("GET /api/configurations/outposts/{id}", fake.handle(func(request *http.Request, _ outpostJSON) (int, any) {
		if outpost := fake.outposts[request.PathValue("id")]; outpost != nil {
			return 200, outpost
		}
		return outpostRefuse(404, "not_found", "Outpost not found")
	}))
	mux.HandleFunc("PUT /api/configurations/outposts/{id}", fake.handle(fake.updateOutpost))
	mux.HandleFunc("DELETE /api/configurations/outposts/{id}", fake.handle(fake.deleteOutpost))
	fake.Server = httptest.NewServer(mux)
	t.Cleanup(fake.Close)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	return fake
}

func (f *outpostAPI) handle(answer func(*http.Request, outpostJSON) (int, any)) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if request.Header.Get("Authorization") != "Bearer token" {
			outpostAnswer(outpostRefuseTo(w, 401, "unauthorized", "Not signed in"))
			return
		}
		if f.old {
			http.NotFound(w, request)
			return
		}
		if f.broken && request.Method == http.MethodGet && request.PathValue("id") != "" {
			outpostAnswer(outpostRefuseTo(w, 500, "internal_error", "Internal Server Error"))
			return
		}
		var body outpostJSON
		if request.Method == http.MethodPost || request.Method == http.MethodPut {
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				status, refusal := outpostRefuse(422, "invalid_input", "Request validation failed")
				outpostAnswer(w, status, refusal)
				return
			}
		}
		status, item := answer(request, body)
		if status == 0 {
			panic(http.ErrAbortHandler)
		}
		if f.accepted == request.Pattern {
			status = http.StatusAccepted
		}
		outpostAnswer(w, status, item)
	}
}

// create makes an item at most once for each Idempotency-Key.
func (f *outpostAPI) create(items map[string]outpostJSON, make func(id string, body outpostJSON) (outpostJSON, *outpostRefusal)) http.HandlerFunc {
	return f.handle(func(request *http.Request, body outpostJSON) (int, any) {
		header, sent := request.Header.Get("Idempotency-Key"), fmt.Sprint(body)
		if header == "" {
			f.made++
			header = fmt.Sprintf("a create without a key %d", f.made)
		}
		if len(header) < 16 {
			return outpostRefuse(422, "invalid_input", "Request validation failed")
		}
		key := f.keys[header]
		if key != nil && key.body != sent {
			return outpostRefuse(422, "idempotency_key_reused", "This Idempotency-Key was used for a different request.")
		}
		if key != nil && !key.failed {
			if item := items[key.id]; item != nil {
				return 201, item
			}
			return outpostRefuse(409, "idempotency_item_missing", "This Idempotency-Key was used, but its item doesn't exist.")
		}
		f.made++
		key = &outpostKey{body: sent, id: fmt.Sprintf("item-%d", f.made)}
		f.keys[header] = key
		item, refusal := make(key.id, body)
		if refusal != nil {
			key.failed = true
			return outpostRefuse(refusal.status, refusal.code, refusal.message)
		}
		items[key.id] = item
		f.creates++
		if f.loseAnswer {
			f.loseAnswer = false
			return 0, nil
		}
		if f.failCreate {
			f.failCreate = false
			return outpostRefuse(500, "internal_error", "Internal Server Error")
		}
		return 201, item
	})
}

func (f *outpostAPI) createIdentity(id string, body outpostJSON) (outpostJSON, *outpostRefusal) {
	name, _ := body["name"].(string)
	issuer, _ := body["issuer"].(string)
	subject, _ := body["subject"].(string)
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`).MatchString(name) || !regexp.MustCompile(`^[^\s*]{1,256}$`).MatchString(subject) || len(issuer) > 500 {
		return nil, &outpostRefusal{422, "invalid_input", "Request validation failed"}
	}
	issuer = strings.TrimSpace(issuer)
	if !strings.HasPrefix(issuer, "https://") || strings.Contains(issuer, "*") {
		return nil, &outpostRefusal{422, "issuer_invalid", "The issuer must be a public https URL"}
	}
	if address, err := url.Parse(issuer); err != nil || address.User != nil || strings.ContainsAny(issuer, "?#") {
		return nil, &outpostRefusal{422, "issuer_mismatch", "The discovery document declares another issuer"}
	}
	issuer = strings.TrimRight(issuer, "/")
	if f.issuerDown || strings.HasSuffix(issuer, ".invalid") {
		return nil, &outpostRefusal{422, "issuer_unreachable", issuer + "/.well-known/openid-configuration answered 404, not a discovery document"}
	}
	for _, identity := range f.identities {
		if identity["name"] == name {
			return nil, &outpostRefusal{409, "name_taken", "An outpost identity with this name already exists"}
		}
	}
	return outpostJSON{
		"id": id, "name": name, "subject": subject,
		// Subimage saves the issuer as the discovery document spells it.
		"issuer":   issuer,
		"audience": "api.tailscale.com/" + id, "tag": "tag:example-prod-outpost", "created_at": time.Now().UTC(),
	}, nil
}

func (f *outpostAPI) deleteIdentity(id string) {
	delete(f.identities, id)
	f.deletedIdentities[id] = true
}

func (f *outpostAPI) createOutpost(id string, body outpostJSON) (outpostJSON, *outpostRefusal) {
	target, _ := body["target"].(outpostJSON)
	outpost := outpostJSON{"outpost_id": id, "created_at": time.Now().UTC(), "updated_at": time.Now().UTC()}
	if body["target"] == nil {
		// No outpost runs behind the fake, so there's no cluster to fill in.
		return nil, &outpostRefusal{422, "outpost_target_missing", "Say what the outpost reaches."}
	}
	kind, _ := target["kind"].(string)
	field, known := map[string]string{
		"server": "", "self_managed_cluster": "name", "eks_cluster": "arn", "gke_cluster": "resource_name", "aks_cluster": "resource_id",
	}[kind]
	if value, _ := target[field].(string); !known || field != "" && value == "" {
		return nil, &outpostRefusal{422, "invalid_input", "Request validation failed"}
	}
	return outpost, f.set(outpost, body["hostname"], target)
}

func (f *outpostAPI) updateOutpost(request *http.Request, body outpostJSON) (int, any) {
	if f.beforeUpdate != nil {
		f.beforeUpdate()
		f.beforeUpdate = nil
	}
	outpost := f.outposts[request.PathValue("id")]
	if outpost == nil {
		return outpostRefuse(404, "not_found", "Outpost not found")
	}
	if identity := f.identityOf(outpost); identity != nil && body["hostname"] != outpost["hostname"] {
		return outpostRefuse(409, "outpost_has_identity", fmt.Sprintf("The outpost joins with the workload identity %s, so its name cannot change. Set up another outpost instead.", identity["name"]))
	}
	target, _ := body["target"].(outpostJSON)
	current, _ := outpost["target"].(outpostJSON)
	if target != nil && current != nil && !outpostSameTarget(target, current) && f.usedBy[request.PathValue("id")] != "" {
		return outpostRefuse(409, "outpost_in_use", "the outpost is in use, so what it reaches cannot change; set up another outpost instead")
	}
	changed := maps.Clone(outpost)
	if refusal := f.set(changed, body["hostname"], target); refusal != nil {
		return outpostRefuse(refusal.status, refusal.code, refusal.message)
	}
	f.outposts[request.PathValue("id")] = changed
	return 200, changed
}

func (f *outpostAPI) deleteOutpost(request *http.Request, _ outpostJSON) (int, any) {
	id := request.PathValue("id")
	outpost := f.outposts[id]
	if outpost == nil {
		return outpostRefuse(404, "not_found", "Outpost not found")
	}
	if user := f.usedBy[id]; user != "" {
		return outpostRefuse(409, "outpost_in_use", "the outpost is used by 1 configuration; remove it from "+user+" first")
	}
	keep := request.URL.Query().Get("keep_identity") == "true" && !f.ignoresKeep
	if identity := f.identityOf(outpost); identity != nil && !keep {
		f.deleteIdentity(identity["id"].(string))
	}
	delete(f.outposts, id)
	if f.afterDelete != nil {
		f.afterDelete()
		f.afterDelete = nil
	}
	if f.loseAnswer {
		f.loseAnswer = false
		return 0, nil
	}
	return 200, outpostJSON{"success": true, "error": nil, "message": "Outpost deleted"}
}

// set changes an outpost, or refuses to. Without a target, the outpost keeps its own.
func (f *outpostAPI) set(outpost outpostJSON, hostname any, target outpostJSON) *outpostRefusal {
	name, _ := hostname.(string)
	name = regexp.MustCompile(`(?i)\.tail[a-z0-9]+\.ts\.net$`).ReplaceAllString(strings.TrimSpace(name), "")
	if !regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`).MatchString(name) {
		return &outpostRefusal{422, "invalid_input", "Request validation failed"}
	}
	// Subimage checks the cluster first. The database then refuses a second hostname.
	hostnameTaken := false
	for _, other := range f.outposts {
		if other["outpost_id"] == outpost["outpost_id"] {
			continue
		}
		hostnameTaken = hostnameTaken || other["hostname"] == name
		if reached, _ := other["target"].(outpostJSON); target != nil && target["kind"] != "server" && reached != nil && outpostSameTarget(target, reached) {
			return &outpostRefusal{409, "outpost_target_taken", "an outpost for this cluster already exists. A cluster has one outpost, running inside it; choose that one instead."}
		}
	}
	if hostnameTaken {
		return &outpostRefusal{409, "outpost_exists", "an outpost named " + name + " already exists. Choose it instead, or name this one differently."}
	}
	outpost["hostname"] = name
	if target != nil {
		if _, ok := target["url"]; !ok && target["kind"] == "server" {
			target["url"] = nil
		}
		outpost["target"] = target
	}
	return nil
}

func (f *outpostAPI) identityOf(outpost outpostJSON) outpostJSON {
	for _, identity := range f.identities {
		if outpost["hostname"] == fmt.Sprintf("example-%s-outpost", identity["name"]) {
			return identity
		}
	}
	return nil
}

// change edits the tenant as somebody else would, between two runs of Terraform.
func (f *outpostAPI) change(edit func()) func() {
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		edit()
	}
}

// holding lists what the tenant has: the ID and the name of each identity, and the ID,
// the hostname, and the target of each outpost.
func (f *outpostAPI) holding() []string {
	var items []string
	for id, identity := range f.identities {
		items = append(items, fmt.Sprintf("identity %s: %s", id, identity["name"]))
	}
	for id, outpost := range f.outposts {
		item := fmt.Sprintf("outpost %s: %s,", id, outpost["hostname"])
		target, _ := outpost["target"].(outpostJSON)
		for _, field := range outpostTargetFields {
			if target[field] != nil {
				item += fmt.Sprintf(" %s", target[field])
			}
		}
		items = append(items, item)
	}
	slices.Sort(items)
	return items
}

// holds checks what the tenant has after an apply.
func (f *outpostAPI) holds(want ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if got := f.holding(); !slices.Equal(got, want) {
			return fmt.Errorf("the tenant has %q, want %q", got, want)
		}
		return nil
	}
}

// noLongerInUse is a last step that takes each outpost out of its configuration, so
// that Terraform can delete it when the test ends.
func (f *outpostAPI) noLongerInUse() resource.TestStep {
	return resource.TestStep{PreConfig: f.change(func() { clear(f.usedBy) }), RefreshState: true}
}

var outpostTargetFields = []string{"kind", "url", "name", "arn", "resource_name", "resource_id"}

func outpostSameTarget(a, b outpostJSON) bool {
	for _, field := range outpostTargetFields {
		one, _ := a[field].(string)
		other, _ := b[field].(string)
		// Azure ignores the letter case of a resource ID, and so does Subimage.
		if one != other && !(field == "resource_id" && strings.EqualFold(one, other)) {
			return false
		}
	}
	return true
}

func outpostSorted(items map[string]outpostJSON, by string) []outpostJSON {
	// Subimage gives an empty list as [], and not as null.
	return slices.AppendSeq([]outpostJSON{}, slices.Values(slices.SortedFunc(maps.Values(items), func(a, b outpostJSON) int {
		return strings.Compare(a[by].(string), b[by].(string))
	})))
}

func outpostRefuse(status int, code, message string) (int, any) {
	refusal := outpostJSON{"success": false, "error": code, "message": message, "details": nil}
	if code == "invalid_input" {
		refusal["details"] = outpostJSON{"errors": []outpostJSON{{"type": "value_error", "loc": []string{"body"}, "msg": "Value error"}}}
	}
	return status, refusal
}

func outpostRefuseTo(w http.ResponseWriter, status int, code, message string) (http.ResponseWriter, int, any) {
	_, body := outpostRefuse(status, code, message)
	return w, status, body
}

func outpostAnswer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encoded, _ := json.Marshal(body)
	_, _ = io.WriteString(w, string(encoded))
}
