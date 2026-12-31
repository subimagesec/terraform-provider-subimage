package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// destinationRouteAPI is a tenant that keeps destination routes in memory.
// TestAccFakeMatchesSubimageDestinationRoutes compares its answers with Subimage's.
type destinationRouteAPI struct {
	*httptest.Server

	mu      sync.Mutex
	routes  map[string]map[string]any
	keys    map[string]string
	creates int

	// old answers as a version of Subimage without this API.
	old bool
	// onCreate runs after a create is saved, and returns whether it answered.
	onCreate func(http.ResponseWriter) bool
}

// The settings that each destination takes, and whether it needs them.
var destinationRouteSettings = map[string]map[string]bool{
	"slack":   {"channel": true, "channel_name": false},
	"email":   {"recipients": false},
	"webhook": {"url": true},
	"linear":  {"teamId": true, "team_name": false, "projectId": false, "project_name": false},
	"jira":    {"projectKey": true, "issueType": false, "cloudId": false, "priorityId": false, "priorityName": false, "doneTransitionName": false},
}

func newDestinationRouteAPI(t *testing.T) *destinationRouteAPI {
	t.Helper()
	fake := &destinationRouteAPI{routes: map[string]map[string]any{}, keys: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		answerDestinationRoute(w, 200, map[string]any{"access_token": "token", "token_type": "bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/", http.NotFound)
	mux.HandleFunc("GET /api/destinations/routes", fake.list)
	mux.HandleFunc("POST /api/destinations/routes", fake.create)
	mux.HandleFunc("GET /api/destinations/routes/{id}", fake.read)
	mux.HandleFunc("PATCH /api/destinations/routes/{id}", fake.update)
	mux.HandleFunc("DELETE /api/destinations/routes/{id}", fake.delete)
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if fake.old && strings.HasPrefix(r.URL.Path, "/api/destinations") {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(fake.Close)
	return fake
}

func setDestinationRouteTenant(t *testing.T, fake *destinationRouteAPI) {
	t.Helper()
	t.Setenv("SUBIMAGE_ENDPOINT", fake.URL)
	t.Setenv("SUBIMAGE_TOKEN_URL", fake.URL+"/oauth2/token")
	t.Setenv("SUBIMAGE_CLIENT_ID", "client_example")
	t.Setenv("SUBIMAGE_CLIENT_SECRET", "secret")
}

// set, save, and clear are what somebody else does in Subimage.
func (f *destinationRouteAPI) set(name, field string, value any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, route := range f.routes {
		if route["name"] == name {
			route[field] = value
		}
	}
}

func (f *destinationRouteAPI) save(id, name, destination string, settings map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[id] = savedDestinationRoute(id, map[string]any{"name": name, "destination": destination, "settings": settings, "enabled": true, "filter": nil})
}

func (f *destinationRouteAPI) clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.routes)
}

// held returns what the tenant holds, without the values that only the server knows.
func (f *destinationRouteAPI) held() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	routes := []string{}
	for _, route := range f.routes {
		text, _ := json.Marshal(map[string]any{
			"name": route["name"], "destination": route["destination"], "settings": route["settings"], "filter": route["filter"], "enabled": route["enabled"],
		})
		routes = append(routes, string(text))
	}
	slices.Sort(routes)
	return routes
}

func (f *destinationRouteAPI) list(w http.ResponseWriter, _ *http.Request) {
	items := slices.AppendSeq([]map[string]any{}, maps.Values(f.routes))
	answerDestinationRoute(w, 200, map[string]any{
		"items": items, "total_count": len(f.routes), "limit": 1, "offset": 0,
	})
}

func (f *destinationRouteAPI) create(w http.ResponseWriter, r *http.Request) {
	f.creates++
	body, ok := readDestinationRoute(w, r)
	if !ok {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if id, repeated := f.keys[key]; repeated && key != "" {
		answerDestinationRoute(w, 201, f.routes[id])
		return
	}
	route := map[string]any{"enabled": false, "filter": nil, "settings": map[string]any{}}
	maps.Copy(route, body)
	name, _ := route["name"].(string)
	destination, _ := route["destination"].(string)
	if name == "" || destinationRouteSettings[destination] == nil {
		refuseDestinationRouteFields(w, "invalid_input", "Request validation failed", "body", "destination")
		return
	}
	if !canSaveDestinationRoute(w, route) {
		return
	}
	id := fmt.Sprintf("route-%d", f.creates)
	f.routes[id], f.keys[key] = savedDestinationRoute(id, route), id
	if f.onCreate == nil || !f.onCreate(w) {
		answerDestinationRoute(w, 201, f.routes[id])
	}
}

func (f *destinationRouteAPI) read(w http.ResponseWriter, r *http.Request) {
	if route, found := f.find(w, r); found {
		answerDestinationRoute(w, 200, route)
	}
}

func (f *destinationRouteAPI) update(w http.ResponseWriter, r *http.Request) {
	body, ok := readDestinationRoute(w, r)
	if !ok {
		return
	}
	for field, value := range body {
		if value == nil && field != "filter" {
			refuseDestinationRouteFields(w, "invalid_input", "Request validation failed", "body")
			return
		}
	}
	current, found := f.find(w, r)
	if !found {
		return
	}
	route := maps.Clone(current)
	maps.Copy(route, body)
	if canSaveDestinationRoute(w, route) {
		id := r.PathValue("id")
		f.routes[id] = savedDestinationRoute(id, route)
		answerDestinationRoute(w, 200, f.routes[id])
	}
}

// delete succeeds for a route that doesn't exist, as the API does.
func (f *destinationRouteAPI) delete(w http.ResponseWriter, r *http.Request) {
	delete(f.routes, r.PathValue("id"))
	answerDestinationRoute(w, 200, map[string]any{"success": true, "error": nil, "message": "Destination route deleted successfully"})
}

func (f *destinationRouteAPI) find(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	route, found := f.routes[r.PathValue("id")]
	if !found {
		refuseDestinationRoute(w, 404, "route_not_found", "Route not found", nil)
	}
	return route, found
}

func savedDestinationRoute(id string, route map[string]any) map[string]any {
	kind := "notification"
	if route["destination"] == "linear" || route["destination"] == "jira" {
		kind = "ticket"
	}
	return map[string]any{
		"route_id": id, "name": route["name"], "destination": route["destination"], "event_kind": kind,
		"settings": route["settings"], "filter": route["filter"], "enabled": route["enabled"],
		"created_at": "2026-01-01T00:00:00Z", "updated_at": time.Now().UTC().Format(time.RFC3339), "last_delivered_at": nil,
	}
}

func readDestinationRoute(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	var route map[string]any
	body, _ := io.ReadAll(r.Body)
	ok := json.Unmarshal(body, &route) == nil
	for field := range route {
		ok = ok && slices.Contains([]string{"name", "destination", "settings", "filter", "enabled"}, field)
	}
	if !ok {
		refuseDestinationRouteFields(w, "invalid_input", "Request validation failed", "body")
	}
	return route, ok
}

// canSaveDestinationRoute checks the settings and the filter, and fills in the
// defaults that the API fills in.
func canSaveDestinationRoute(w http.ResponseWriter, route map[string]any) bool {
	destination, _ := route["destination"].(string)
	given, _ := route["settings"].(map[string]any)
	settings := map[string]any{}
	for name, value := range given {
		if _, known := destinationRouteSettings[destination][name]; !known {
			refuseDestinationRouteFields(w, "validation_error", "Unprocessable Content", name)
			return false
		}
		if value != nil {
			settings[name] = value
		}
	}
	for name, required := range destinationRouteSettings[destination] {
		if _, set := settings[name]; required && !set {
			refuseDestinationRouteFields(w, "validation_error", "Unprocessable Content", name)
			return false
		}
	}
	if destination == "jira" {
		for name, value := range map[string]string{"issueType": "Task", "doneTransitionName": "Done"} {
			if _, set := settings[name]; !set {
				settings[name] = value
			}
		}
	}
	route["settings"] = settings

	filter, _ := route["filter"].(map[string]any)
	if filter == nil {
		return true
	}
	conditions, _ := filter["conditions"].([]any)
	valid := len(conditions) > 0
	for _, item := range conditions {
		condition, _ := item.(map[string]any)
		_, isScore := condition["value"].(float64)
		_, isList := condition["value"].([]any)
		if condition["field"] == "priority_score" {
			valid = valid && isScore && condition["operator"] != "in"
		} else {
			valid = valid && isList && condition["operator"] == "in"
		}
	}
	if !valid {
		refuseDestinationRouteFields(w, "validation_error", "Unprocessable Content", "conditions")
		return false
	}
	if filter["mode"] == nil {
		filter["mode"] = "match_all"
	}
	return true
}

func refuseDestinationRouteFields(w http.ResponseWriter, code, message string, loc ...string) {
	refuseDestinationRoute(w, 422, code, message, map[string]any{"errors": []any{
		map[string]any{"type": "invalid", "loc": loc, "msg": "Input should be valid"},
	}})
}

func refuseDestinationRoute(w http.ResponseWriter, status int, code, message string, details any) {
	answerDestinationRoute(w, status, map[string]any{"success": false, "error": code, "message": message, "details": details})
}

func answerDestinationRoute(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
