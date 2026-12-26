package provider

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

func testSettingsForm(t *testing.T) *settingsForm {
	t.Helper()
	var published api.ConfigurationTypeFormResponse
	err := json.Unmarshal([]byte(`{"id": "kubernetes.self_managed",
		"state_schema": {
			"$defs": {"Cluster": {"type": "object", "required": ["name"], "properties": {
				"name": {"type": "string", "minLength": 2, "maxLength": 5, "pattern": "^[a-z]+$"},
				"strict": {"type": "boolean", "default": false}}}},
			"properties": {
				"clusters": {"type": "array", "items": {"$ref": "#/$defs/Cluster"}},
				"regions": {"type": "array", "items": {"type": "string"}},
				"limit": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
				"lookahead": {"type": "string", "pattern": "^(?!x)"},
				"account_id": {"type": "string", "readOnly": true}}},
		"settings_form": [
			{"name": "clusters", "title": "", "type": "list", "description": "", "required": false, "default": []},
			{"name": "limit", "title": "", "type": "int", "description": "", "required": false, "default": 100}]}`), &published)
	if err != nil {
		t.Fatal(err)
	}
	return newSettingsForm(&published)
}

func decode(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestConfigurationSettingsMeanTheSame(t *testing.T) {
	form := testSettingsForm(t)
	for _, test := range []struct {
		name, setting, a, b string
		want                bool
	}{
		{"the same", "regions", `["a", "b"]`, `["a", "b"]`, true},
		{"an order that matters", "regions", `["a", "b"]`, `["b", "a"]`, false},
		{"an order that doesn't matter", "clusters", `[{"name": "aa"}, {"name": "bb"}]`, `[{"name": "bb"}, {"name": "aa"}]`, true},
		{"the same item twice", "clusters", `[{"name": "aa"}, {"name": "aa"}]`, `[{"name": "aa"}, {"name": "bb"}]`, false},
		{"one item more", "clusters", `[{"name": "aa"}]`, `[{"name": "aa"}, {"name": "bb"}]`, false},
		{"a default that was filled in", "clusters", `[{"name": "aa"}]`, `[{"name": "aa", "strict": false}]`, true},
		{"another value than the default", "clusters", `[{"name": "aa"}]`, `[{"name": "aa", "strict": true}]`, false},
		{"not set, and the default", "limit", `null`, `100`, true},
		{"not set, and another value", "limit", `null`, `5`, false},
	} {
		if got := form.sameSetting(test.setting, decode(t, test.a), decode(t, test.b)); got != test.want {
			t.Errorf("%s: got %t", test.name, got)
		}
	}
	if form.sameSetting("regions", []any{unknown{}}, []any{unknown{}}) {
		t.Error("two unknown values are never known to be the same")
	}
}

func TestConfigurationSettingsInOnlyOnePlace(t *testing.T) {
	form := testSettingsForm(t)
	none, explicit, other := settings{}, settings{"limit": 100.0}, settings{"limit": 5.0}
	for _, test := range []struct {
		name           string
		state, code    settings
		imported, want bool
	}{
		{"a default is added to the code", none, explicit, false, false},
		{"a default leaves the code", explicit, none, false, false},
		{"the code states a default after an import", none, explicit, true, true},
		{"the code states another value after an import", none, other, true, false},
		{"the code leaves out an imported setting", other, none, true, false},
	} {
		if got := form.sameSettings(test.state, test.code, test.imported); got != test.want {
			t.Errorf("%s: got %t", test.name, got)
		}
	}
}

func TestConfigurationSettingsCheck(t *testing.T) {
	form := testSettingsForm(t)
	for text, want := range map[string]string{
		`{"clusters": [{"name": "aa", "strict": true}], "limit": 5}`: "",
		// The server accepts these too.
		`{"clusters": [{"name": " aa ", "strict": "true"}], "limit": "5"}`: "",
		`{"lookahead": "x"}`:                          "",
		`{"other": 1}`:                                "no setting named other",
		`{"account_id": "1"}`:                         "Subimage sets account_id itself",
		`{"limit": "many"}`:                           "limit must be a number",
		`{"clusters": {}}`:                            "clusters must be a list",
		`{"clusters": ["aa"]}`:                        "clusters[0] must be an object",
		`{"clusters": [{"name": "aa"}, {}]}`:          "clusters[1] needs a value for name",
		`{"clusters": [{"name": "aa", "zone": 1}]}`:   "clusters[0] has no value named zone",
		`{"clusters": [{"name": "aa", "strict": 1}]}`: "clusters[0].strict must be true or false",
		`{"clusters": [{"name": 1}]}`:                 "clusters[0].name must be a string",
		`{"clusters": [{"name": "a"}]}`:               "at least 2 characters",
		`{"clusters": [{"name": "aaaaaa"}]}`:          "at most 5 characters",
		`{"clusters": [{"name": "A-A"}]}`:             "must match the pattern",
	} {
		got := strings.Join(form.check(decode(t, text).(map[string]any)), "\n")
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
	if got := form.check(settings{"limit": unknown{}, "clusters": []any{unknown{}, map[string]any{"name": unknown{}}}}); got != nil {
		t.Errorf("unknown values: got %q", got)
	}
}

func TestConfigurationSettingsConvert(t *testing.T) {
	want := decode(t, `{"text": "a", "number": 0.1, "large": 123456789012, "on": true, "list": [1, "b", [false]], "object": {"a": {"b": "c"}}}`).(map[string]any)
	got, known, err := parseSettings(types.DynamicValue(fromJSON(want)))
	if err != nil || !known || !reflect.DeepEqual(map[string]any(got), want) {
		t.Errorf("got %v, %t, %v", got, known, err)
	}

	// Null means not set, at every depth.
	null := objectOf(map[string]attr.Value{"a": types.StringNull(), "b": objectOf(map[string]attr.Value{"c": types.StringNull()})})
	if got, _, _ := parseSettings(types.DynamicValue(null)); !reflect.DeepEqual(got, settings{"b": map[string]any{}}) {
		t.Errorf("got %v", got)
	}
	if _, known, err := parseSettings(types.DynamicUnknown()); known || err != nil {
		t.Errorf("unknown settings: got %t, %v", known, err)
	}
	if _, _, err := parseSettings(types.DynamicValue(types.StringValue("a"))); err == nil {
		t.Error("a string isn't settings")
	}
}
