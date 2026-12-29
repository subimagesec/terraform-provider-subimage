package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// configurationType is what the provider has to know about a type, beyond the
// form that the API publishes for it.
type configurationType struct {
	// unordered names the lists whose order means nothing to Subimage.
	unordered []string
	// targets names the list of what the configuration reads, and lost says what
	// happens to an item that leaves it.
	targets, lost string
	// clusterOutposts is whether target_outpost_ids belongs to the type.
	clusterOutposts bool
}

// configurationTypes holds the types that the provider accepts. Add one when its
// tests pass.
var configurationTypes = map[string]configurationType{
	"aws.accounts": {
		// The order of resource_functions matters: a run reads the resources in it.
		unordered: []string{"account_ids", "regions"},
		targets:   "account_ids",
		lost:      "Subimage stops reading an account that the configuration loses, unless another configuration reads it.",
	},
	"kubernetes.self_managed": {
		unordered:       []string{"clusters"},
		targets:         "clusters",
		lost:            "A cluster that the configuration loses also loses its outpost here. The next run deletes its data, unless another configuration reads it.",
		clusterOutposts: true,
	},
}

func supportedTypes() string {
	return strings.Join(slices.Sorted(maps.Keys(configurationTypes)), ", ")
}

// unknown stands for a value that Terraform learns only during the apply.
type unknown struct{}

// settings are a configuration's settings as JSON holds them, without the ones
// that are null: in Terraform, null is the same as not set.
type settings map[string]any

// settingValues returns each setting as the user wrote it. It returns nil when the
// settings are null, and known is false when Terraform doesn't know them yet.
func settingValues(value types.Dynamic) (values map[string]attr.Value, known bool, err error) {
	if value.IsUnknown() || value.IsUnderlyingValueUnknown() {
		return nil, false, nil
	}
	if value.IsNull() || value.IsUnderlyingValueNull() {
		return nil, true, nil
	}
	switch value := value.UnderlyingValue().(type) {
	case types.Object:
		return value.Attributes(), true, nil
	case types.Map:
		return value.Elements(), true, nil
	}
	return nil, true, errors.New("settings must be an object, such as { clusters = [{ name = \"example\" }] }")
}

func parseSettings(value types.Dynamic) (parsed settings, known bool, err error) {
	values, known, err := settingValues(value)
	if err != nil || !known {
		return nil, known, err
	}
	parsed = settings{}
	for name, value := range values {
		if value := toJSON(value); value != nil {
			parsed[name] = value
		}
	}
	return parsed, true, nil
}

func toJSON(value attr.Value) any {
	if value.IsUnknown() {
		return unknown{}
	}
	if value.IsNull() {
		return nil
	}
	list := func(elements []attr.Value) any {
		items := make([]any, len(elements))
		for i, element := range elements {
			items[i] = toJSON(element)
		}
		return items
	}
	object := func(members map[string]attr.Value) any {
		fields := map[string]any{}
		for name, member := range members {
			if member := toJSON(member); member != nil {
				fields[name] = member
			}
		}
		return fields
	}
	switch value := value.(type) {
	case types.Dynamic:
		return toJSON(value.UnderlyingValue())
	case types.String:
		return value.ValueString()
	case types.Bool:
		return value.ValueBool()
	case types.Number:
		// The API's answers hold numbers in this form too.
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
	panic(fmt.Sprintf("Terraform sent a setting of type %T", value))
}

// fromJSON returns a value in the form that Terraform gives to the same value in
// a user's code.
func fromJSON(value any) attr.Value {
	switch value := value.(type) {
	case string:
		return types.StringValue(value)
	case bool:
		return types.BoolValue(value)
	case float64:
		// Terraform reads decimal numbers with this precision.
		number, _, _ := big.ParseFloat(strconv.FormatFloat(value, 'g', -1, 64), 10, 512, big.ToNearestEven)
		return types.NumberValue(number)
	case []any:
		elements, elementTypes := make([]attr.Value, len(value)), make([]attr.Type, len(value))
		for i, element := range value {
			elements[i] = fromJSON(element)
			elementTypes[i] = elements[i].Type(context.Background())
		}
		return types.TupleValueMust(elementTypes, elements)
	case map[string]any:
		members := map[string]attr.Value{}
		for name, member := range value {
			if member != nil {
				members[name] = fromJSON(member)
			}
		}
		return objectOf(members)
	}
	return types.StringNull()
}

func objectOf(members map[string]attr.Value) types.Object {
	memberTypes := map[string]attr.Type{}
	for name, member := range members {
		memberTypes[name] = member.Type(context.Background())
	}
	return types.ObjectValueMust(memberTypes, members)
}

// settingsForm is the form that the API publishes for a type's settings.
type settingsForm struct {
	typeID    string
	schema    map[string]any
	defaults  map[string]any
	unordered []string
}

func newSettingsForm(form *api.ConfigurationTypeFormResponse) *settingsForm {
	defaults := map[string]any{}
	for _, field := range form.SettingsForm {
		// The schema leaves out a default that the server computes, such as an empty
		// list. The form has it.
		if field.Default != nil {
			defaults[field.Name] = field.Default
		}
	}
	return &settingsForm{
		typeID:    form.Id,
		schema:    form.StateSchema,
		defaults:  defaults,
		unordered: configurationTypes[form.Id].unordered,
	}
}

func (f *settingsForm) properties() map[string]any {
	properties, _ := f.schema["properties"].(map[string]any)
	return properties
}

// isComputed reports whether Subimage sets the setting itself.
func (f *settingsForm) isComputed(name string) bool {
	property, _ := f.properties()[name].(map[string]any)
	return property["readOnly"] == true
}

func (f *settingsForm) isDefault(name string, value any) bool {
	return f.sameSetting(name, value, nil)
}

// sameSetting reports whether two values of a setting mean the same to Subimage.
// A nil value stands for a setting that isn't set.
func (f *settingsForm) sameSetting(name string, a, b any) bool {
	if a == nil {
		a = f.defaults[name]
	}
	if b == nil {
		b = f.defaults[name]
	}
	node, _ := f.properties()[name].(map[string]any)
	if listA, ok := a.([]any); ok && slices.Contains(f.unordered, name) {
		listB, ok := b.([]any)
		return ok && f.sameItems(listA, listB, node)
	}
	return f.same(a, b, node)
}

// sameSettings reports whether the code asks for what the state holds. A setting
// that is in only one of them is a change, even with its default as the value: the
// state records which settings Terraform manages. An imported state can't record
// that yet, and leaves out the settings that have their default.
func (f *settingsForm) sameSettings(state, code settings, imported bool) bool {
	for name := range mergeKeys(state, code) {
		if state[name] == nil && !imported || code[name] == nil {
			return false
		}
		if !f.sameSetting(name, state[name], code[name]) {
			return false
		}
	}
	return true
}

// importedSettings returns every setting that somebody changed from its default.
func importedSettings(form *settingsForm, current map[string]any) (types.Dynamic, settings) {
	values, saved := map[string]attr.Value{}, settings{}
	for name, value := range current {
		if value != nil && !form.isComputed(name) && !form.isDefault(name, value) {
			values[name], saved[name] = fromJSON(value), value
		}
	}
	if len(values) == 0 {
		return types.DynamicNull(), saved
	}
	return types.DynamicValue(objectOf(values)), saved
}

// refreshedSettings keeps the user's own form of each setting that nobody changed
// since the server returned it, and takes the server's value for the others.
func refreshedSettings(form *settingsForm, managed types.Dynamic, saved settings, current map[string]any) (types.Dynamic, settings) {
	written, _, _ := settingValues(managed)
	values, now, changed := maps.Clone(written), settings{}, false
	for name, value := range written {
		if value.IsNull() {
			continue
		}
		now[name] = current[name]
		if form.sameSetting(name, saved[name], current[name]) {
			continue
		}
		changed = true
		if current[name] == nil {
			delete(values, name)
		} else {
			values[name] = fromJSON(current[name])
		}
	}
	if !changed {
		return managed, now
	}
	return types.DynamicValue(objectOf(values)), now
}

func computedSettings(form *settingsForm, current map[string]any) types.Dynamic {
	values := map[string]attr.Value{}
	for name, value := range current {
		if value != nil && form.isComputed(name) {
			values[name] = fromJSON(value)
		}
	}
	return types.DynamicValue(objectOf(values))
}

func (f *settingsForm) sameItems(a, b []any, node map[string]any) bool {
	items, _ := f.resolve(node)["items"].(map[string]any)
	left := slices.Clone(b)
	for _, item := range a {
		i := slices.IndexFunc(left, func(other any) bool { return f.same(item, other, items) })
		if i < 0 {
			return false
		}
		left = slices.Delete(left, i, i+1)
	}
	return len(left) == 0
}

func (f *settingsForm) same(a, b any, node map[string]any) bool {
	node = f.resolve(node)
	switch a := a.(type) {
	case []any:
		b, ok := b.([]any)
		if !ok || len(a) != len(b) {
			return false
		}
		items, _ := node["items"].(map[string]any)
		for i := range a {
			if !f.same(a[i], b[i], items) {
				return false
			}
		}
		return true
	case map[string]any:
		b, ok := b.(map[string]any)
		if !ok {
			return false
		}
		members, _ := node["properties"].(map[string]any)
		for name := range mergeKeys(a, b) {
			member, _ := members[name].(map[string]any)
			valueA, valueB := a[name], b[name]
			// The server fills in the default of a value that was left out.
			if valueA == nil {
				valueA = member["default"]
			}
			if valueB == nil {
				valueB = member["default"]
			}
			if !f.same(valueA, valueB, member) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

func mergeKeys(a, b map[string]any) map[string]any {
	merged := map[string]any{}
	maps.Copy(merged, a)
	maps.Copy(merged, b)
	return merged
}

// resolve follows a reference, and skips the null in a value that can be null.
func (f *settingsForm) resolve(node map[string]any) map[string]any {
	// A schema can refer to itself, so the number of steps has a limit.
	for range 10 {
		if reference, ok := node["$ref"].(string); ok {
			definitions, _ := f.schema["$defs"].(map[string]any)
			node, _ = definitions[strings.TrimPrefix(reference, "#/$defs/")].(map[string]any)
			continue
		}
		choices := choicesOf(node)
		if len(choices) != 1 {
			return node
		}
		node = choices[0]
	}
	return node
}

func choicesOf(node map[string]any) []map[string]any {
	var choices []map[string]any
	list, _ := node["anyOf"].([]any)
	for _, item := range list {
		if choice, ok := item.(map[string]any); ok && choice["type"] != "null" {
			choices = append(choices, choice)
		}
	}
	return choices
}

// check returns what the form says is wrong with the settings. It skips what
// Terraform doesn't know yet, and rules that it can't read. The server checks
// everything again.
func (f *settingsForm) check(values settings) []string {
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(values)) {
		node, exists := f.properties()[name].(map[string]any)
		switch {
		case !exists:
			problems = append(problems, fmt.Sprintf("%s has no setting named %s. %s", f.typeID, name, f.settingNames()))
		case f.isComputed(name):
			problems = append(problems, fmt.Sprintf("Subimage sets %s itself. Remove it from settings, and read it from the computed attribute.", name))
		default:
			problems = append(problems, f.checkValue(name, values[name], node)...)
		}
	}
	return problems
}

// unlisted returns the values that aren't among the options that the form has for
// their setting. Subimage saves some of them, and then ignores them.
func (f *settingsForm) unlisted(values settings) []string {
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(values)) {
		node, _ := f.properties()[name].(map[string]any)
		options, limited := node["options"].([]any)
		if !limited {
			continue
		}
		items, isList := values[name].([]any)
		if !isList {
			items = []any{values[name]}
		}
		for _, item := range items {
			if text, ok := item.(string); ok && !slices.Contains(options, any(text)) {
				problems = append(problems, fmt.Sprintf("- %s in settings.%s", strconv.Quote(text), name))
			}
		}
	}
	return problems
}

func (f *settingsForm) settingNames() string {
	var names []string
	for _, name := range slices.Sorted(maps.Keys(f.properties())) {
		if !f.isComputed(name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "This type has no settings."
	}
	return "Its settings are: " + strings.Join(names, ", ") + "."
}

func (f *settingsForm) checkValue(name string, value any, node map[string]any) []string {
	if value == nil || value == (unknown{}) {
		return nil
	}
	node = f.resolve(node)
	switch node["type"] {
	case "string":
		text, ok := value.(string)
		if !ok {
			return []string{name + " must be a string."}
		}
		return checkText(name, text, node)
	case "boolean":
		if _, ok := value.(bool); !ok && !isText(value, func(text string) error { _, err := strconv.ParseBool(text); return err }) {
			return []string{name + " must be true or false."}
		}
	case "integer", "number":
		if _, ok := value.(float64); !ok && !isText(value, func(text string) error { _, err := strconv.ParseFloat(text, 64); return err }) {
			return []string{name + " must be a number."}
		}
	case "array":
		list, ok := value.([]any)
		if !ok {
			return []string{name + " must be a list."}
		}
		items, _ := node["items"].(map[string]any)
		var problems []string
		for i, item := range list {
			problems = append(problems, f.checkValue(fmt.Sprintf("%s[%d]", name, i), item, items)...)
		}
		return problems
	case "object":
		object, ok := value.(map[string]any)
		if !ok {
			return []string{name + " must be an object."}
		}
		return f.checkObject(name, object, node)
	}
	return nil
}

func (f *settingsForm) checkObject(name string, object, node map[string]any) []string {
	properties, described := node["properties"].(map[string]any)
	if !described {
		return nil
	}
	var problems []string
	for _, member := range slices.Sorted(maps.Keys(object)) {
		schema, exists := properties[member].(map[string]any)
		if !exists {
			problems = append(problems, fmt.Sprintf("%s has no value named %s. It accepts: %s.", name, member, strings.Join(slices.Sorted(maps.Keys(properties)), ", ")))
			continue
		}
		problems = append(problems, f.checkValue(name+"."+member, object[member], schema)...)
	}
	required, _ := node["required"].([]any)
	for _, member := range required {
		if member, _ := member.(string); object[member] == nil {
			problems = append(problems, fmt.Sprintf("%s needs a value for %s.", name, member))
		}
	}
	return problems
}

// checkText ignores the spaces around a value, because the server removes them
// from some values before it checks, and the form doesn't say which.
func checkText(name, text string, node map[string]any) []string {
	text = strings.TrimSpace(text)
	length := float64(utf8.RuneCountInString(text))
	if shortest, ok := node["minLength"].(float64); ok && length < shortest {
		return []string{fmt.Sprintf("%s must have at least %.0f characters.", name, shortest)}
	}
	if longest, ok := node["maxLength"].(float64); ok && length > longest {
		return []string{fmt.Sprintf("%s must have at most %.0f characters.", name, longest)}
	}
	if pattern, ok := node["pattern"].(string); ok {
		// The server writes patterns for Python, and Go can't read all of them.
		if expression, err := regexp.Compile(pattern); err == nil && !expression.MatchString(text) {
			return []string{fmt.Sprintf("%s must match the pattern %s.", name, pattern)}
		}
	}
	return nil
}

// The server also accepts a number or a boolean that is written as a string.
func isText(value any, parse func(string) error) bool {
	text, ok := value.(string)
	return ok && parse(text) == nil
}
