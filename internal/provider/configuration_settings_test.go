package provider

import (
	"testing"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// The tests of the resource show how settings work in Terraform. This one is here
// because no type of Subimage has such a pattern today, but a new version can.
func TestConfigurationSettingsLeaveAPatternThatGoCannotReadToSubimage(t *testing.T) {
	form := newSettingsForm(&api.ConfigurationTypeFormResponse{
		Id: "example.type",
		StateSchema: map[string]any{"properties": map[string]any{
			"domain": map[string]any{"type": "string", "pattern": "^(?!internal)"},
		}},
	})

	if problems := form.check(settings{"domain": "internal.example.com"}); problems != nil {
		t.Errorf("the check says %q", problems)
	}
}
