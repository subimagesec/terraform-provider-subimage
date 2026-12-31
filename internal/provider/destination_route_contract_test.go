package provider

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
)

// TestAccFakeMatchesSubimageDestinationRoutes sends the same requests to the fake
// and, with TF_ACC=1, to the tenant in the SUBIMAGE_ environment variables. Both
// have to give the answers in destinationRouteContract. Every route that it makes
// is off, so that the tenant sends nothing.
func TestAccFakeMatchesSubimageDestinationRoutes(t *testing.T) {
	// The tenant is first, because the fake replaces its environment variables.
	if os.Getenv("TF_ACC") != "" {
		t.Run("tenant", checkDestinationRouteContract)
	}
	t.Run("fake", func(t *testing.T) {
		setDestinationRouteTenant(t, newDestinationRouteAPI(t))
		checkDestinationRouteContract(t)
	})
}

const (
	destinationRouteRefusal = `{"success": "boolean", "error": "string", "message": "string", "details": "null"}`
	destinationRouteInvalid = `{"success": "boolean", "error": "string", "message": "string",
		"details": {"errors": [{"type": "string", "loc": "array", "msg": "string"}]}}`
)

func destinationRouteAnswer(settings, filter string) string {
	return `{
		"route_id": "string", "name": "string", "destination": "string", "event_kind": "string", "enabled": "boolean",
		"created_at": "string", "updated_at": "string", "last_delivered_at": "null",
		"settings": ` + settings + `, "filter": ` + filter + `
	}`
}

// The requests run in this order. ROUTE stands for the ID that the last create
// returned. In the fields of an answer, a string is the JSON type of a value.
var destinationRouteContract = []struct {
	name, request, body string
	status              int
	contentType, code   string
	fields              string
}{
	{
		name:    "a path that Subimage doesn't have",
		request: "GET /api/destinations/tf-acc-unknown",
		status:  404, contentType: "text/plain",
	},
	{
		name:    "list the routes",
		request: "GET /api/destinations/routes?limit=1",
		status:  200, contentType: "application/json",
		fields: `{"items": "array", "total_count": "number", "limit": "number", "offset": "number"}`,
	},
	{
		name:    "read a missing route",
		request: "GET /api/destinations/routes/tf-acc-missing",
		status:  404, contentType: "application/json", code: "route_not_found",
		fields: destinationRouteRefusal,
	},
	{
		name:    "update a missing route",
		request: "PATCH /api/destinations/routes/tf-acc-missing",
		body:    `{"enabled": false}`,
		status:  404, contentType: "application/json", code: "route_not_found",
		fields: destinationRouteRefusal,
	},
	{
		name:    "delete a missing route",
		request: "DELETE /api/destinations/routes/tf-acc-missing",
		status:  200, contentType: "application/json",
		fields: `{"success": "boolean", "error": "null", "message": "string"}`,
	},
	{
		name:    "create with an unknown destination",
		request: "POST /api/destinations/routes",
		body:    `{"name": "tf-acc-route", "destination": "pager", "settings": {}}`,
		status:  422, contentType: "application/json", code: "invalid_input",
		fields: destinationRouteInvalid,
	},
	{
		name:    "create without a required setting",
		request: "POST /api/destinations/routes",
		body:    `{"name": "tf-acc-route", "destination": "slack", "settings": {}}`,
		status:  422, contentType: "application/json", code: "validation_error",
		fields: destinationRouteInvalid,
	},
	{
		name:    "create with an unknown setting",
		request: "POST /api/destinations/routes",
		body:    `{"name": "tf-acc-route", "destination": "slack", "settings": {"channel": "C0123456789", "chanel_name": "example"}}`,
		status:  422, contentType: "application/json", code: "validation_error",
		fields: destinationRouteInvalid,
	},
	{
		name:    "create with a filter that has no conditions",
		request: "POST /api/destinations/routes",
		body:    `{"name": "tf-acc-route", "destination": "slack", "settings": {"channel": "C0123456789"}, "filter": {"conditions": []}}`,
		status:  422, contentType: "application/json", code: "validation_error",
		fields: destinationRouteInvalid,
	},
	{
		name:    "create a route to Jira, which gets the default settings",
		request: "POST /api/destinations/routes",
		body: `{"name": "tf-acc-route", "destination": "jira", "enabled": false, "settings": {"projectKey": "SEC"},
			"filter": {"conditions": [{"field": "priority_score", "operator": "gte", "value": 80}]}}`,
		status: 201, contentType: "application/json",
		fields: destinationRouteAnswer(`{"projectKey": "string", "issueType": "string", "doneTransitionName": "string"}`,
			`{"mode": "string", "conditions": [{"field": "string", "operator": "string", "value": "number"}]}`),
	},
	{
		name:    "update only the filter",
		request: "PATCH /api/destinations/routes/ROUTE",
		body:    `{"filter": {"mode": "match_any", "conditions": [{"field": "exposure", "operator": "in", "value": ["internet_exposed"]}]}}`,
		status:  200, contentType: "application/json",
		fields: destinationRouteAnswer(`{"projectKey": "string", "issueType": "string", "doneTransitionName": "string"}`,
			`{"mode": "string", "conditions": [{"field": "string", "operator": "string", "value": ["string"]}]}`),
	},
	{
		name:    "update the name to null",
		request: "PATCH /api/destinations/routes/ROUTE",
		body:    `{"name": null}`,
		status:  422, contentType: "application/json", code: "invalid_input",
		fields: destinationRouteInvalid,
	},
	{
		name:    "update to another destination, without a filter",
		request: "PATCH /api/destinations/routes/ROUTE",
		body:    `{"destination": "email", "settings": {"recipients": ["security@example.com"]}, "filter": null}`,
		status:  200, contentType: "application/json",
		fields: destinationRouteAnswer(`{"recipients": ["string"]}`, `"null"`),
	},
	{
		name:    "read the route",
		request: "GET /api/destinations/routes/ROUTE",
		status:  200, contentType: "application/json",
		fields: destinationRouteAnswer(`{"recipients": ["string"]}`, `"null"`),
	},
	{
		name:    "delete the route",
		request: "DELETE /api/destinations/routes/ROUTE",
		status:  200, contentType: "application/json",
		fields: `{"success": "boolean", "error": "null", "message": "string"}`,
	},
	{
		name:    "read the deleted route",
		request: "GET /api/destinations/routes/ROUTE",
		status:  404, contentType: "application/json", code: "route_not_found",
		fields: destinationRouteRefusal,
	},
}

func checkDestinationRouteContract(t *testing.T) {
	// Two runs can use the same tenant at once.
	name := "tf-acc-" + acctest.RandString(10)
	api := signInToSubimage(t)
	id := "tf-acc-missing"
	t.Cleanup(func() {
		if response, _ := sendToSubimage(t, api, "DELETE /api/destinations/routes/"+id, ""); response.StatusCode != 200 {
			t.Errorf("HTTP %d for the deletion of the route %s. Delete it in Subimage", response.StatusCode, name)
		}
	})

	for _, test := range destinationRouteContract {
		response, body := sendToSubimage(t, api,
			strings.ReplaceAll(test.request, "ROUTE", id), strings.ReplaceAll(test.body, "tf-acc-route", name))

		contentType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
		if response.StatusCode != test.status || contentType != test.contentType {
			t.Errorf("%s: HTTP %d with %s, want HTTP %d with %s", test.name, response.StatusCode, contentType, test.status, test.contentType)
			continue
		}
		if test.fields == "" {
			continue
		}
		var want, got any
		if err := json.Unmarshal([]byte(test.fields), &want); err != nil {
			t.Fatalf("%s: the fields in the test: %s", test.name, err)
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("%s: the answer isn't JSON", test.name)
			continue
		}
		for _, difference := range fieldDifferences("answer", want, got) {
			t.Errorf("%s: %s", test.name, difference)
		}
		answer, _ := got.(map[string]any)
		if test.code != "" && answer["error"] != test.code {
			t.Errorf("%s: the error code is %v, want %s", test.name, answer["error"], test.code)
		}
		if test.status == 201 {
			id, _ = answer["route_id"].(string)
		}
	}
}
