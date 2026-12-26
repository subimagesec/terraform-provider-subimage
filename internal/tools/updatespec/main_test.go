package main

import (
	"encoding/json"
	"testing"
)

func TestTrimKeepsOnlyWhatTheProviderUses(t *testing.T) {
	var spec object
	err := json.Unmarshal([]byte(`{
		"paths": {
			"/api/credentials": {
				"get": {"schema": {"$ref": "#/components/schemas/Page"}},
				"put": {"deprecated": true, "schema": {"$ref": "#/components/schemas/Old"}}
			},
			"/api/credentials-export": {"get": {}},
			"/api/configurations/old": {"get": {"deprecated": true}},
			"/api/findings/details/{rule_id}": {"get": {}},
			"/api/findings/details/{rule_id}/history": {"get": {}},
			"/api/issues": {"get": {"schema": {"$ref": "#/components/schemas/Issue"}}}
		},
		"components": {"schemas": {
			"Page": {"discriminator": {"mapping": {"a": "#/components/schemas/Item"}}},
			"Item": {"self": {"$ref": "#/components/schemas/Item"}},
			"Old": {}, "Issue": {}
		}}
	}`), &spec)
	if err != nil {
		t.Fatal(err)
	}

	if err := trim(spec); err != nil {
		t.Fatal(err)
	}

	assertKeys(t, "paths", spec["paths"], "/api/credentials", "/api/findings/details/{rule_id}")
	assertKeys(t, "operations", spec["paths"].(object)["/api/credentials"], "get")
	assertKeys(t, "schemas", spec["components"].(object)["schemas"], "Page", "Item")
}

func TestTrimRefusesASpecificationWithoutTheOperations(t *testing.T) {
	if err := trim(object{"paths": object{"/api/issues": object{"get": object{}}}}); err == nil {
		t.Fatal("trim accepted a specification that would generate an empty client")
	}
}

func assertKeys(t *testing.T, what string, node any, want ...string) {
	t.Helper()
	got := node.(object)
	if len(got) != len(want) {
		t.Errorf("%s = %v, want only %v", what, got, want)
	}
	for _, key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("%s is missing %q", what, key)
		}
	}
}
