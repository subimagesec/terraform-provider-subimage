// Command updatespec copies the public Subimage API specification into this
// repository, with only the operations that the provider uses. With -check, it
// compares the two instead, and fails if they differ.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const publicSpec = "https://docs.subimage.io/api/openapi-public.json"

// Add a prefix here when a new resource needs more of the API. A prefix that ends
// in a parameter stands for that path alone.
var pathPrefixes = []string{
	"/api/configurations",
	"/api/credentials",
	"/api/destinations/routes",
	"/api/findings/custom-rules",
	"/api/findings/details/{rule_id}",
	"/api/notifications/settings",
	"/api/outposts/identities",
}

type object = map[string]any

func main() {
	from := flag.String("from", publicSpec, "URL or file to read the specification from")
	to := flag.String("to", "internal/client/api/openapi.json", "file to write")
	checkOnly := flag.Bool("check", false, "compare the specification with the file, and don't write it")
	flag.Parse()
	command := run
	if *checkOnly {
		command = check
	}
	if err := command(*from, *to); err != nil {
		log.Fatal(err)
	}
}

func run(from, to string) error {
	spec, err := load(from)
	if err != nil {
		return err
	}
	if err := trim(spec); err != nil {
		return err
	}
	out, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(to, append(out, '\n'), 0o644)
}

func load(from string) (object, error) {
	raw, err := read(from)
	if err != nil {
		return nil, err
	}
	var spec object
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("read %s: %w", from, err)
	}
	return spec, nil
}

func read(from string) ([]byte, error) {
	if !strings.HasPrefix(from, "https://") {
		return os.ReadFile(from)
	}
	client := http.Client{Timeout: time.Minute}
	response, err := client.Get(from)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get %s: %s", from, response.Status)
	}
	return io.ReadAll(response.Body)
}

// trim drops the deprecated operations, the ones outside pathPrefixes, and the
// schemas that only those used.
func trim(spec object) error {
	paths, _ := spec["paths"].(object)
	for path, value := range paths {
		item, _ := value.(object)
		operations := 0
		for method, value := range item {
			operation, ok := value.(object)
			if !ok {
				continue
			}
			if operation["deprecated"] == true {
				delete(item, method)
				continue
			}
			operations++
		}
		if operations == 0 || !wanted(path) {
			delete(paths, path)
		}
	}
	if len(paths) == 0 {
		return errors.New("the specification has none of the operations that the provider uses")
	}

	components, _ := spec["components"].(object)
	schemas, _ := components["schemas"].(object)
	used := map[string]bool{}
	collect(paths, schemas, used)
	for name := range schemas {
		if !used[name] {
			delete(schemas, name)
		}
	}

	spec["info"] = object{"title": "Subimage REST API", "version": "latest"}
	delete(spec, "tags")
	return nil
}

func wanted(path string) bool {
	for _, prefix := range pathPrefixes {
		if path == prefix || !strings.HasSuffix(prefix, "}") && strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func collect(node any, schemas object, used map[string]bool) {
	switch node := node.(type) {
	case object:
		for _, value := range node {
			collect(value, schemas, used)
		}
	case []any:
		for _, value := range node {
			collect(value, schemas, used)
		}
	case string:
		// A discriminator names its schemas in plain strings, not in "$ref".
		name, ok := strings.CutPrefix(node, "#/components/schemas/")
		if ok && !used[name] {
			used[name] = true
			collect(schemas[name], schemas, used)
		}
	}
}
