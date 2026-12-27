package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSpecificationKeepsOnlyWhatTheProviderUses(t *testing.T) {
	got := update(t, `{
		"info": {"title": "The whole API", "version": "7"},
		"paths": {
			"/api/credentials": {
				"get": {"schema": {"$ref": "#/components/schemas/Page"}},
				"put": {"deprecated": true, "schema": {"$ref": "#/components/schemas/Old"}}
			},
			"/api/credentials-export": {"get": {}},
			"/api/configurations/old": {"get": {"deprecated": true}},
			"/api/issues": {"get": {"schema": {"$ref": "#/components/schemas/Issue"}}}
		},
		"components": {"schemas": {
			"Page": {"discriminator": {"mapping": {"a": "#/components/schemas/Item"}}},
			"Item": {"self": {"$ref": "#/components/schemas/Item"}},
			"Old": {}, "Issue": {}
		}}
	}`)

	want := `{
  "components": {
    "schemas": {
      "Item": {
        "self": {
          "$ref": "#/components/schemas/Item"
        }
      },
      "Page": {
        "discriminator": {
          "mapping": {
            "a": "#/components/schemas/Item"
          }
        }
      }
    }
  },
  "info": {
    "title": "Subimage REST API",
    "version": "latest"
  },
  "paths": {
    "/api/credentials": {
      "get": {
        "schema": {
          "$ref": "#/components/schemas/Page"
        }
      }
    }
  }
}
`
	if got != want {
		t.Errorf("the specification is:\n%s\nwant:\n%s", got, want)
	}
}

func TestSpecificationKeepsOneRuleDetailPathAlone(t *testing.T) {
	got := update(t, `{"paths": {
		"/api/findings/details/{rule_id}": {"get": {}},
		"/api/findings/details/{rule_id}/history": {"get": {}}
	}}`)

	want := `{
  "info": {
    "title": "Subimage REST API",
    "version": "latest"
  },
  "paths": {
    "/api/findings/details/{rule_id}": {
      "get": {}
    }
  }
}
`
	if got != want {
		t.Errorf("the specification is:\n%s\nwant:\n%s", got, want)
	}
}

// Such a specification would generate a client without any calls.
func TestSpecificationWithoutTheProvidersPathsIsRefused(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "from.json"), filepath.Join(t.TempDir(), "to.json")
	if err := os.WriteFile(from, []byte(`{"paths": {"/api/issues": {"get": {}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := run(from, to); err == nil {
		t.Error("the specification was accepted")
	}
	if _, err := os.Stat(to); err == nil {
		t.Error("the old specification was overwritten")
	}
}

// update runs the command on a specification, and returns the file that it writes.
func update(t *testing.T, spec string) string {
	t.Helper()
	from, to := filepath.Join(t.TempDir(), "from.json"), filepath.Join(t.TempDir(), "to.json")
	if err := os.WriteFile(from, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(from, to); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(to)
	if err != nil {
		t.Fatal(err)
	}
	return string(written)
}
