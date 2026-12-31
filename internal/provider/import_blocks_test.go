package provider

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// wholeTenant is the fakes of all resources behind one address.
type wholeTenant struct {
	outposts       *outpostAPI
	credentials    *credentialFake
	configurations *configurationFake
	mu             sync.Mutex
	// changes has each request that isn't a read.
	changes []string
	// oldList is a path whose list has the name that it had before items.
	oldList string
}

func newWholeTenant(t *testing.T) *wholeTenant {
	t.Helper()
	tenant := &wholeTenant{outposts: newOutpostAPI(t), credentials: newCredentialFake(t), configurations: newConfigurationFake(t)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.URL.Path != "/oauth2/token" {
			tenant.mu.Lock()
			tenant.changes = append(tenant.changes, r.Method+" "+r.URL.Path)
			tenant.mu.Unlock()
		}
		server := tenant.configurations.Server
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/outposts"), strings.HasPrefix(r.URL.Path, "/api/configurations/outposts"):
			server = tenant.outposts.Server
		case strings.HasPrefix(r.URL.Path, "/api/credentials"):
			server = tenant.credentials.Server
		}
		if r.URL.Path == tenant.oldList {
			credentialFakeAnswer(w, 200, map[string]any{"types": []any{}, "identities": []any{}})
			return
		}
		tenant.connect()
		server.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	t.Setenv("SUBIMAGE_ENDPOINT", server.URL)
	return tenant
}

// connect tells the fakes about each other's items.
func (w *wholeTenant) connect() {
	w.outposts.mu.Lock()
	defer w.outposts.mu.Unlock()
	w.credentials.mu.Lock()
	defer w.credentials.mu.Unlock()
	w.configurations.mu.Lock()
	defer w.configurations.mu.Unlock()
	clear(w.configurations.credentials)
	for id := range w.credentials.credentials {
		w.configurations.credentials[id] = true
	}
	clear(w.configurations.outposts)
	for id, outpost := range w.outposts.outposts {
		target, _ := outpost["target"].(outpostJSON)
		cluster, _ := target["name"].(string)
		w.configurations.outposts[id] = cluster
	}
	clear(w.outposts.usedBy)
	for id, configuration := range w.configurations.configurations {
		for _, outpost := range configuration.outposts {
			w.outposts.usedBy[outpost] = id
		}
	}
}

// addCluster makes an identity and an outpost, as somebody did before Terraform.
func (w *wholeTenant) addCluster(name string) (outpostID string) {
	w.outposts.identities["client-"+name] = outpostJSON{
		"id": "client-" + name, "name": name, "issuer": "https://oidc.example.com/" + name, "subject": "system:serviceaccount:subimage-outpost:subimage-outpost",
		"audience": "api.tailscale.com/client-" + name, "tag": "tag:example-prod-outpost", "created_at": "2026-01-01T00:00:00Z",
	}
	id := "outpost_" + name
	w.outposts.outposts[id] = outpostJSON{
		"outpost_id": id, "hostname": "example-" + name + "-outpost", "target": outpostJSON{"kind": "self_managed_cluster", "name": name},
		"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
	}
	return id
}

func (w *wholeTenant) addConfiguration(id, typeID string, state map[string]any, outposts map[string]string) {
	w.configurations.configurations[id] = &fakeConfiguration{
		id: id, typeID: typeID, enabled: true, revision: 1, state: state, bindings: map[string]string{}, outposts: outposts,
	}
}

func (w *wholeTenant) addSharedConfiguration(id string, clusters ...string) {
	list, outposts := []any{}, map[string]string{}
	for _, cluster := range clusters {
		list = append(list, map[string]any{"name": cluster})
		outposts[cluster] = w.addCluster(cluster)
	}
	w.addConfiguration(id, "kubernetes.self_managed", map[string]any{"clusters": list}, outposts)
}

const importProviderCode = `
terraform {
  required_providers {
    subimage = { source = "subimagesec/subimage" }
  }
}
`

// This test does what the migration guide says, with the real commands.
func TestImportBlocksTakeOverATenantWithoutChangingIt(t *testing.T) {
	tenant := newWholeTenant(t)
	var clusters []string
	for number := 1; number <= 8; number++ {
		clusters = append(clusters, fmt.Sprintf("example-%d", number))
	}
	tenant.addSharedConfiguration("cfg_shared", clusters...)
	tenant.credentials.add("github.pat", "Example ${token}", map[string]any{"selected_orgs": []any{"example"}})
	tenant.credentials.add("snowflake.key_pair", nil, map[string]any{"account": "EXAMPLE", "user": "EXAMPLE"})

	accounts := map[string]any{"account_ids": []any{"111111111111", "222222222222"}, "regions": []any{"us-east-1"}, "regions_enforced_by_scp": true}
	tenant.addConfiguration("cfg_aws", "aws.accounts", accounts, map[string]string{"arn:aws:eks:us-east-1:111111111111:cluster/example": "outpost_example-1"})
	tenant.configurations.configurations["cfg_aws"].bindings["read"] = tenant.credentials.addRole("Example").id

	terraform, work := credentialTerraform(t), t.TempDir()
	binary, settings := buildProvider(t)
	run := func(command string, arguments ...string) string {
		t.Helper()
		process := exec.Command(command, arguments...)
		process.Dir = work
		process.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+settings, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1")
		output, err := process.CombinedOutput()
		if err != nil {
			generated, _ := os.ReadFile(filepath.Join(work, "subimage.tf"))
			t.Fatalf("%s %s: %s\n%s\n%s", filepath.Base(command), strings.Join(arguments, " "), err, output, generated)
		}
		return string(output)
	}

	writeCredentialFile(t, filepath.Join(work, "main.tf"), importProviderCode)
	writeCredentialFile(t, filepath.Join(work, "imports.tf"), run(binary, "import-blocks"))
	plan := run(terraform, "plan", "-input=false", "-no-color", "-generate-config-out=subimage.tf", "-out=tfplan")
	if want := "Plan: 21 to import, 0 to add, 0 to change, 0 to destroy."; !strings.Contains(plan, want) {
		t.Errorf("the plan doesn't say %q:\n%s", want, plan)
	}
	run(terraform, "apply", "-input=false", "tfplan")
	// With this option, a plan that has a change fails.
	run(terraform, "plan", "-input=false", "-detailed-exitcode")

	generated := filepath.Join(work, "subimage.tf")
	code, err := os.ReadFile(generated)
	if err != nil {
		t.Fatal(err)
	}
	var references []string
	for number := 1; number <= 8; number++ {
		references = append(references,
			fmt.Sprintf("= \"outpost_example-%d\"", number), fmt.Sprintf("= subimage_outpost.example_%d.id", number),
			fmt.Sprintf("= \"example-example-%d-outpost\"", number), fmt.Sprintf("= subimage_outpost_identity.example_%d.outpost_hostname", number))
	}
	writeCredentialFile(t, generated, strings.NewReplacer(references...).Replace(string(code)))
	run(terraform, "plan", "-input=false", "-detailed-exitcode")
	if len(tenant.changes) > 0 {
		t.Errorf("the import changed the tenant: %v", tenant.changes)
	}
}

func importBlocks(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	if err := WriteImportBlocks(context.Background(), "test", &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestImportBlocksNameWhatTheyLeaveOut(t *testing.T) {
	tenant := newWholeTenant(t)
	tenant.credentials.add("github.app", nil, map[string]any{})
	tenant.outposts.outposts[tenant.addCluster("unknown")]["target"] = nil
	tenant.outposts.outposts[tenant.addCluster("newer")]["target"] = outpostJSON{"kind": "example_newer_kind"}
	clear(tenant.outposts.identities)
	tenant.addConfiguration("cfg_1", "tenable.tenant", map[string]any{}, map[string]string{})
	tenant.addConfiguration("cfg_2", "tenable.tenant", map[string]any{}, map[string]string{})

	blocks := importBlocks(t)
	for _, want := range []string{"Credentials of the type github.app (1)", "Configurations of the type tenable.tenant (2)", `Outpost "example-unknown-outpost", because Subimage`, `Outpost "example-newer-outpost", because this version`, "Custom rules"} {
		if !strings.Contains(blocks, want) {
			t.Errorf("the output doesn't mention %q:\n%s", want, blocks)
		}
	}
	if strings.Contains(blocks, "import {") {
		t.Errorf("there is a block for an item that Terraform can't manage:\n%s", blocks)
	}
}

func TestImportBlocksGiveEachItemItsOwnAddress(t *testing.T) {
	tenant := newWholeTenant(t)
	tenant.addSharedConfiguration("cfg_1", "example.prod")
	tenant.addSharedConfiguration("cfg_2", "Example-Prod")
	tenant.addSharedConfiguration("cfg_3", "1-example")
	tenant.addSharedConfiguration("cfg_4", "several-1", "several-2")
	tenant.addConfiguration("cfg_5", "aws.accounts", map[string]any{}, map[string]string{"arn:aws:eks:us-east-1:111111111111:cluster/example": "outpost_example"})

	blocks := importBlocks(t)
	for _, want := range []string{
		"to = subimage_configuration.example_prod\n  id = \"cfg_1\"",
		"to = subimage_configuration.example_prod_2\n  id = \"cfg_2\"",
		"to = subimage_configuration._1_example\n  id = \"cfg_3\"",
		"to = subimage_configuration.kubernetes_self_managed\n  id = \"cfg_4\"",
		"to = subimage_configuration.aws_accounts\n  id = \"cfg_5\"",
	} {
		if !strings.Contains(blocks, want) {
			t.Errorf("the output doesn't have %q:\n%s", want, blocks)
		}
	}
}

// The list has more items than one page.
func TestImportBlocksReadEveryPage(t *testing.T) {
	tenant := newWholeTenant(t)
	for number := range 130 {
		tenant.addConfiguration(fmt.Sprintf("cfg_%d", number), "kubernetes.self_managed", map[string]any{"clusters": []any{}}, map[string]string{})
	}
	if blocks := importBlocks(t); strings.Count(blocks, "import {") != 130 {
		t.Errorf("there are %d blocks, want 130", strings.Count(blocks, "import {"))
	}
}

// A person redirects the output to a file, so half a list would look like all of it.
func TestImportBlocksWriteNothingWhenAListFails(t *testing.T) {
	for name, test := range map[string]struct {
		broken func(*testing.T, *wholeTenant)
		want   string
	}{
		"an old tenant":           {func(_ *testing.T, tenant *wholeTenant) { tenant.credentials.old = true }, "ask Subimage support to update your tenant"},
		"old identities":          {func(_ *testing.T, tenant *wholeTenant) { tenant.oldList = "/api/outposts/identities" }, "ask Subimage support to update your tenant"},
		"old credential types":    {func(_ *testing.T, tenant *wholeTenant) { tenant.oldList = "/api/credentials/types" }, "ask Subimage support to update your tenant"},
		"no environment variable": {func(t *testing.T, _ *wholeTenant) { t.Setenv("SUBIMAGE_CLIENT_SECRET", "") }, "set the SUBIMAGE_CLIENT_SECRET environment variable"},
	} {
		t.Run(name, func(t *testing.T) {
			tenant := newWholeTenant(t)
			tenant.addSharedConfiguration("cfg_1", "example")
			test.broken(t, tenant)
			var out bytes.Buffer
			err := WriteImportBlocks(context.Background(), "test", &out)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
			if out.Len() > 0 {
				t.Errorf("it wrote %q", out.String())
			}
		})
	}
}
