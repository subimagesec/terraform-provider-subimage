package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// warnAboutReplacedValues compares what the code starts to manage with what is in
// Subimage now. Terraform ignored those values until now, so the plan shows them as
// additions, although the apply replaces what somebody else put there.
func (r *configurationResource) warnAboutReplacedValues(ctx context.Context, form *settingsForm, plan, state configurationModel) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	names, code := newlyManagedSettings(form, plan.Settings, state.Settings)
	managedSlots := state.CredentialIDs.Elements()
	newSlots := plan.CredentialIDs.IsUnknown() || slices.ContainsFunc(slices.Collect(maps.Keys(plan.CredentialIDs.Elements())), func(slot string) bool {
		return managedSlots[slot] == nil
	})
	newOutposts := state.TargetOutpostIDs.IsNull() && !plan.TargetOutpostIDs.IsNull()
	if len(names) == 0 && !newSlots && !newOutposts {
		return diagnostics
	}
	found, err := r.tenant.ConfigurationsGetConfigurationWithResponse(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		return diagnostics
	}
	if err != nil {
		diagnostics.AddError("Can't read the configuration", err.Error())
		return diagnostics
	}

	var lines []string
	losesTargets := false
	for _, name := range names {
		now := found.JSON200.State[name]
		if form.isDefault(name, now) || form.sameSetting(name, now, code[name]) {
			continue
		}
		line := "- settings." + name
		if lost := form.lostItems(name, now, code[name]); len(lost) > 0 {
			line += " loses " + strings.Join(lost, ", ")
			losesTargets = losesTargets || name == configurationTypes[form.typeID].targets
		}
		lines = append(lines, line)
	}
	planned := plan.CredentialIDs.Elements()
	slots := slotsOf(found.JSON200.Bindings)
	for _, slot := range slices.Sorted(maps.Keys(slots)) {
		id, inCode := planned[slot]
		if managedSlots[slot] == nil && (inCode || plan.CredentialIDs.IsUnknown()) && !types.StringValue(slots[slot]).Equal(id) {
			lines = append(lines, fmt.Sprintf("- credential_ids.%s loses %s", slot, slots[slot]))
		}
	}
	if outposts := outpostsOf(found.JSON200); newOutposts && len(outposts) > 0 && !plan.TargetOutpostIDs.Equal(mapOf(outposts)) {
		line := "- target_outpost_ids"
		var lost []string
		for _, cluster := range slices.Sorted(maps.Keys(outposts)) {
			if !types.StringValue(outposts[cluster]).Equal(plan.TargetOutpostIDs.Elements()[cluster]) {
				lost = append(lost, cluster)
			}
		}
		if len(lost) > 0 {
			line += " loses the outpost of " + strings.Join(lost, ", ")
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return diagnostics
	}

	detail := fmt.Sprintf("Terraform didn't manage these parts of %s before. Their values in Subimage differ from the code, and the apply replaces them:\n%s", state.ID.ValueString(), strings.Join(lines, "\n"))
	if losesTargets {
		detail += "\n\n" + configurationTypes[form.typeID].lost
	}
	if hasUnknown(plan.Settings) || hasUnknown(plan.CredentialIDs) || hasUnknown(plan.TargetOutpostIDs) {
		detail += "\n\nTerraform doesn't know all of the new values yet, so some of these can stay."
	}
	diagnostics.AddWarning("The apply replaces values that are in Subimage now", detail+"\n\nTo keep a value, add it to the code before you apply.")
	return diagnostics
}

// newlyManagedSettings returns the settings that are in the code and not in the
// state, and the values in the code. When Terraform knows nothing about the code's
// settings yet, that can be any of them.
func newlyManagedSettings(form *settingsForm, plan, state types.Dynamic) ([]string, settings) {
	code, known, _ := parseSettings(plan)
	if !known {
		code = settings{}
		for name := range form.properties() {
			if !form.isComputed(name) {
				code[name] = unknown{}
			}
		}
	}
	managed, _, _ := parseSettings(state)
	var names []string
	for _, name := range slices.Sorted(maps.Keys(code)) {
		if managed[name] == nil {
			names = append(names, name)
		}
	}
	return names, code
}

func hasUnknown(value attr.Value) bool {
	terraformValue, err := value.ToTerraformValue(context.Background())
	return err != nil || !terraformValue.IsFullyKnown()
}

// lostItems names what the configuration reads now and the code leaves out. Other
// lists have none, because an empty one can mean everything, such as every region.
func (f *settingsForm) lostItems(name string, now, code any) []string {
	if name != configurationTypes[f.typeID].targets {
		return nil
	}
	names := func(list any) []string {
		var names []string
		items, _ := list.([]any)
		for _, item := range items {
			if fields, ok := item.(map[string]any); ok {
				item = fields["name"]
			}
			if name, ok := item.(string); ok {
				names = append(names, name)
			}
		}
		return names
	}
	kept := names(code)
	return slices.DeleteFunc(names(now), func(name string) bool { return slices.Contains(kept, name) })
}
