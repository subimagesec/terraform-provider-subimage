package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// credentialSettings are a credential's settings as JSON holds them, without the
// ones that are null: in Terraform, null is the same as not set.
type credentialSettings map[string]any

// credentialUnknown stands for a value that Terraform learns only during the apply.
type credentialUnknown struct{}

// credentialSettingValues returns each setting as the user wrote it. Known is false
// when Terraform doesn't know yet which settings there are.
func credentialSettingValues(value types.Dynamic) (values map[string]attr.Value, known bool, err error) {
	switch {
	case value.IsUnknown() || value.IsUnderlyingValueUnknown():
		return nil, false, nil
	case value.IsNull() || value.IsUnderlyingValueNull():
		return nil, true, nil
	}
	switch value := value.UnderlyingValue().(type) {
	case types.Object:
		return value.Attributes(), true, nil
	case types.Map:
		return value.Elements(), true, nil
	}
	return nil, true, errors.New(`settings must be an object, such as { account_ids = ["123456789012"] }.`)
}

func parseCredentialSettings(value types.Dynamic) (settings credentialSettings, known bool, err error) {
	values, known, err := credentialSettingValues(value)
	settings = credentialSettings{}
	for name, value := range values {
		if value := credentialJSON(value); value != nil {
			settings[name] = value
		}
	}
	return settings, known, err
}

func credentialJSON(value attr.Value) any {
	if value.IsUnknown() {
		return credentialUnknown{}
	}
	if value.IsNull() {
		return nil
	}
	list := func(elements []attr.Value) any {
		items := make([]any, len(elements))
		for i, element := range elements {
			items[i] = credentialJSON(element)
		}
		return items
	}
	object := func(members map[string]attr.Value) any {
		fields := map[string]any{}
		for name, member := range members {
			fields[name] = credentialJSON(member)
		}
		return fields
	}
	switch value := value.(type) {
	case types.Dynamic:
		return credentialJSON(value.UnderlyingValue())
	case types.String:
		return value.ValueString()
	case types.Bool:
		return value.ValueBool()
	case types.Number:
		number, _ := value.ValueBigFloat().Float64()
		return number
	case types.List:
		return list(value.Elements())
	case types.Set:
		return list(value.Elements())
	case types.Tuple:
		return list(value.Elements())
	case types.Map:
		return object(value.Elements())
	case types.Object:
		return object(value.Attributes())
	}
	// The value stays out of the message: somebody can have put a secret here.
	panic(fmt.Sprintf("Terraform sent a setting of type %T", value))
}

// credentialValue returns a value in the form that Terraform gives to the same
// value in a user's code.
func credentialValue(value any) attr.Value {
	switch value := value.(type) {
	case string:
		return types.StringValue(value)
	case bool:
		return types.BoolValue(value)
	case float64:
		return types.NumberValue(big.NewFloat(value))
	case []any:
		elements, elementTypes := make([]attr.Value, len(value)), make([]attr.Type, len(value))
		for i, element := range value {
			elements[i] = credentialValue(element)
			elementTypes[i] = elements[i].Type(context.Background())
		}
		return types.TupleValueMust(elementTypes, elements)
	case map[string]any:
		members := map[string]attr.Value{}
		for name, member := range value {
			members[name] = credentialValue(member)
		}
		return credentialObject(members)
	}
	return types.StringNull()
}

func credentialObject(members map[string]attr.Value) types.Object {
	memberTypes := map[string]attr.Type{}
	for name, member := range members {
		memberTypes[name] = member.Type(context.Background())
	}
	return types.ObjectValueMust(memberTypes, members)
}

// credentialForm says which settings a credential type has.
type credentialForm map[string]map[string]any

func newCredentialForm(credentialType api.CredentialTypeResponse) credentialForm {
	form := credentialForm{}
	properties, _ := credentialType.StateSchema["properties"].(map[string]any)
	for name, property := range properties {
		form[name], _ = property.(map[string]any)
	}
	return form
}

// isComputed reports whether Subimage sets the setting itself.
func (f credentialForm) isComputed(name string) bool { return f[name]["readOnly"] == true }

func (f credentialForm) isDefault(name string, value any) bool {
	standard := f[name]["default"]
	// The schema leaves out the default of a list when it's empty.
	if list, ok := value.([]any); ok && len(list) == 0 && standard == nil {
		return true
	}
	return reflect.DeepEqual(value, standard)
}

func (f credentialForm) writable() []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(f)), f.isComputed)
}

// keepsComputed reports whether an edit leaves every computed value as it is.
func (f credentialForm) keepsComputed() bool {
	for name, property := range f {
		if f.isComputed(name) && property["x-kept-on-edit"] != true {
			return false
		}
	}
	return true
}

// snapshot returns the settings that a user can write, as the server holds them.
func (f credentialForm) snapshot(current map[string]any) credentialSettings {
	saved := credentialSettings{}
	for _, name := range f.writable() {
		if current[name] != nil {
			saved[name] = current[name]
		}
	}
	return saved
}

// credentialNote is a computed setting that holds the text of a provider's errors.
const credentialNote = "verification_note"

// computed returns every value that Subimage sets, with null for one that it hasn't
// set yet, so that code can refer to it. The state never gets the text of an error,
// because a provider can quote a secret there.
func (f credentialForm) computed(current map[string]any) types.Dynamic {
	values := map[string]attr.Value{}
	for name := range f {
		if f.isComputed(name) && name != credentialNote {
			values[name] = credentialValue(current[name])
		}
	}
	return types.DynamicValue(credentialObject(values))
}

// settings returns every setting that a user can write, with null for one that has
// no value.
func (f credentialForm) settings(current map[string]any) types.Dynamic {
	values := map[string]attr.Value{}
	for _, name := range f.writable() {
		values[name] = credentialValue(current[name])
	}
	return types.DynamicValue(credentialObject(values))
}

// imported returns every setting that somebody changed from its default.
func (f credentialForm) imported(current map[string]any) types.Dynamic {
	values := map[string]attr.Value{}
	for name, value := range f.snapshot(current) {
		if !f.isDefault(name, value) {
			values[name] = credentialValue(value)
		}
	}
	if len(values) == 0 {
		return types.DynamicNull()
	}
	return types.DynamicValue(credentialObject(values))
}

// refreshed keeps the user's own form of each setting that nobody changed since the
// server returned it, and takes the server's value for the others.
func (f credentialForm) refreshed(managed types.Dynamic, saved credentialSettings, current map[string]any) types.Dynamic {
	written, _, _ := credentialSettingValues(managed)
	values, changed := maps.Clone(written), false
	for name, value := range written {
		if value.IsNull() || reflect.DeepEqual(saved[name], current[name]) {
			continue
		}
		changed = true
		if current[name] == nil {
			delete(values, name)
		} else {
			values[name] = credentialValue(current[name])
		}
	}
	if !changed {
		return managed
	}
	return types.DynamicValue(credentialObject(values))
}

// adopts reports whether the code has a setting that Terraform didn't manage before.
// The state has to record it, although nothing changes in Subimage, so that Terraform
// resets it when it leaves the code. An import can't know that the code has a setting
// with its default, so that alone is no change after an import.
func (f credentialForm) adopts(code, state credentialSettings, imported bool) bool {
	for name, value := range code {
		if _, managed := state[name]; !managed && !(imported && f.isDefault(name, value)) {
			return true
		}
	}
	return false
}

// credentialChanges returns the settings to send. Null resets a setting that is no
// longer in the code. A setting that is new in the code and that already has its
// value needs no change.
func credentialChanges(code, state, saved credentialSettings) map[string]any {
	changes := map[string]any{}
	for name, value := range code {
		before, managed := state[name]
		if !managed {
			before = saved[name]
		}
		if !reflect.DeepEqual(value, before) {
			changes[name] = value
		}
	}
	for name := range state {
		if _, kept := code[name]; !kept {
			changes[name] = nil
		}
	}
	return changes
}

// check returns what is wrong with the settings, as far as the provider can tell.
// The server checks the values. A message never holds a value, because somebody can
// put a secret in the wrong place.
func (f credentialForm) check(credentialType api.CredentialTypeResponse, settings credentialSettings) []string {
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		switch _, exists := f[name]; {
		case slices.Contains(credentialSecretFields(credentialType), name):
			problems = append(problems, fmt.Sprintf("%s is a secret, and settings are stored in the state. Remove it from settings. %s", name, credentialSecretAdvice(credentialType)))
		case !exists:
			known := "This type has no settings."
			if names := f.writable(); len(names) > 0 {
				known = "Its settings are: " + strings.Join(names, ", ") + "."
			}
			problems = append(problems, fmt.Sprintf("%s has no setting named %s. %s", credentialType.Id, name, known))
		case f.isComputed(name):
			problems = append(problems, fmt.Sprintf("Subimage sets %s itself. Remove it from settings, and read it from the computed attribute.", name))
		}
	}
	required, _ := credentialType.StateSchema["required"].([]any)
	for _, name := range required {
		if name, _ := name.(string); settings[name] == nil && !f.isComputed(name) {
			description, _ := f[name]["description"].(string)
			problems = append(problems, strings.TrimSpace(fmt.Sprintf("%s needs a value for %s. %s", credentialType.Id, name, description)))
		}
	}
	return problems
}
