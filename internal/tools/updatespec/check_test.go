package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckNamesWhatChangedInTheAPI(t *testing.T) {
	const saved = `{
		"paths": {"/api/credentials": {"get": {"summary": "List", "schema": {"$ref": "#/components/schemas/Page"}}}},
		"components": {"schemas": {"Page": {"properties": {"title": {"type": "string", "description": "A title."}}}}}
	}`
	const advice = "the API has changed. To update the client, run \"make update-spec\":\n- "
	for name, test := range map[string]struct{ current, want string }{
		"nothing": {saved, ""},
		"text": {`{
			"paths": {"/api/credentials": {"get": {"summary": "List credentials", "schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "string", "description": "Another text."}}}}}
		}`, ""},
		"another path of the API": {`{
			"paths": {"/api/credentials": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}, "/api/issues": {"get": {}}},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "string"}}}}}
		}`, ""},
		"deprecated operation": {`{
			"paths": {
				"/api/credentials": {"get": {"deprecated": true, "schema": {"$ref": "#/components/schemas/Page"}}},
				"/api/credentials/all": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}
			},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "string"}}}}}
		}`, advice + "GET /api/credentials/all: new\n- GET /api/credentials: deprecated or removed"},
		"text of a path": {`{
			"paths": {"/api/credentials": {"summary": "Credentials", "get": {"schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "string"}}}}}
		}`, ""},
		"address that gives the access token": {`{
			"paths": {"/api/credentials": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {
				"schemas": {"Page": {"properties": {"title": {"type": "string"}}}},
				"securitySchemes": {"oauth2": {"flows": {"clientCredentials": {"tokenUrl": "https://auth.example.com/token"}}}}
			}
		}`, advice + "authentication: changed"},
		"field named like a text": {`{
			"paths": {"/api/credentials": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "integer"}}}}}
		}`, advice + "schema Page: changed"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := changes(t, saved, test.current); got != test.want {
				t.Errorf("the check says:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
}

func TestCheckComparesDefaultsAsTheyAre(t *testing.T) {
	spec := func(value string) string {
		return `{
			"paths": {"/api/credentials": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {"schemas": {"Page": {"default": ` + value + `}}}
		}`
	}

	got := changes(t, spec(`{}`), spec(`{"title": "x"}`))

	if !strings.HasSuffix(got, "- schema Page: changed") {
		t.Errorf("the check says %q, want a change of the default", got)
	}
}

// changes saves one specification, and returns what the check says about another.
func changes(t *testing.T, saved, current string) string {
	t.Helper()
	directory := t.TempDir()
	before, now, file := filepath.Join(directory, "before.json"), filepath.Join(directory, "now.json"), filepath.Join(directory, "saved.json")
	for path, spec := range map[string]string{before: saved, now: current} {
		if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := run(before, file); err != nil {
		t.Fatal(err)
	}
	if err := check(now, file); err != nil {
		return err.Error()
	}
	return ""
}
