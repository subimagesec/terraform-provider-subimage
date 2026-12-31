package main

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// check fails if the API has changed since the file was written. It names each
// operation and schema that differs, and ignores changes to their text.
func check(from, file string) error {
	current, err := load(from)
	if err != nil {
		return err
	}
	if err := trim(current); err != nil {
		return err
	}
	saved, err := load(file)
	if err != nil {
		return err
	}
	changes := slices.Concat(
		compare(operations(saved), operations(current), "deprecated or removed"),
		compare(schemas(saved), schemas(current), "removed"),
		compare(authentication(saved), authentication(current), "removed"))
	if len(changes) == 0 {
		return nil
	}
	return errors.New("the API has changed. To update the client, run \"make update-spec\":\n- " + strings.Join(changes, "\n- "))
}

func compare(saved, current object, gone string) []string {
	var changes []string
	for name, old := range saved {
		now, exists := current[name]
		switch {
		case !exists:
			changes = append(changes, name+": "+gone)
		case !reflect.DeepEqual(withoutText(old), withoutText(now)):
			changes = append(changes, name+": changed")
		}
	}
	for name := range current {
		if _, exists := saved[name]; !exists {
			changes = append(changes, name+": new")
		}
	}
	slices.Sort(changes)
	return changes
}

func operations(spec object) object {
	found := object{}
	paths, _ := spec["paths"].(object)
	for path, value := range paths {
		item, _ := withoutText(value).(object)
		for method, operation := range item {
			found[fmt.Sprintf("%s %s", strings.ToUpper(method), path)] = operation
		}
	}
	return found
}

func schemas(spec object) object {
	found := object{}
	components, _ := spec["components"].(object)
	all, _ := components["schemas"].(object)
	for name, schema := range all {
		found["schema "+name] = schema
	}
	return found
}

func authentication(spec object) object {
	components, _ := spec["components"].(object)
	return object{"authentication": []any{spec["security"], components["securitySchemes"]}}
}

// withoutText copies a node without the parts that only people read.
func withoutText(node any) any {
	switch node := node.(type) {
	case object:
		kept := object{}
		for key, value := range node {
			switch key {
			case "description", "example", "examples", "summary", "title":
			// Values can have any of those names in them.
			case "const", "default", "enum", "mapping":
				kept[key] = value
			// The keys of properties are the names of fields, which can be any of those.
			case "properties":
				fields := object{}
				properties, _ := value.(object)
				for name, field := range properties {
					fields[name] = withoutText(field)
				}
				kept[key] = fields
			default:
				kept[key] = withoutText(value)
			}
		}
		return kept
	case []any:
		kept := make([]any, len(node))
		for i, value := range node {
			kept[i] = withoutText(value)
		}
		return kept
	}
	return node
}
