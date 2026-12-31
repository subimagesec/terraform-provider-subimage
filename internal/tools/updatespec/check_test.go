package main

import (
	"os"
	"path/filepath"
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
		"field named like a text": {`{
			"paths": {"/api/credentials": {"get": {"schema": {"$ref": "#/components/schemas/Page"}}}},
			"components": {"schemas": {"Page": {"properties": {"title": {"type": "integer"}}}}}
		}`, advice + "schema Page: changed"},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			from, before, file := filepath.Join(directory, "from.json"), filepath.Join(directory, "before.json"), filepath.Join(directory, "to.json")
			for path, spec := range map[string]string{from: test.current, before: saved} {
				if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := run(before, file); err != nil {
				t.Fatal(err)
			}

			got := ""
			if err := check(from, file); err != nil {
				got = err.Error()
			}

			if got != test.want {
				t.Errorf("the check says:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
}
