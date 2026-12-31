package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// importItem is something in the tenant that Terraform can take over.
type importItem struct {
	resource, name, id, about string
}

// WriteImportBlocks writes an import block for each item in the tenant that the
// provider can manage. It signs in as the provider does, and only reads.
func WriteImportBlocks(ctx context.Context, version string, out io.Writer) error {
	config := client.Config{
		UserAgent: "terraform-provider-subimage/" + version,
		TokenURL:  os.Getenv("SUBIMAGE_TOKEN_URL"),
	}
	for _, setting := range []struct {
		variable string
		target   *string
	}{
		{"SUBIMAGE_ENDPOINT", &config.Endpoint},
		{"SUBIMAGE_CLIENT_ID", &config.ClientID},
		{"SUBIMAGE_CLIENT_SECRET", &config.ClientSecret},
	} {
		if *setting.target = os.Getenv(setting.variable); *setting.target == "" {
			return fmt.Errorf("set the %s environment variable", setting.variable)
		}
	}
	connection, err := client.New(config)
	if err != nil {
		return err
	}
	tenant := newTenant(connection)

	var items []importItem
	var leftOut []string
	for _, list := range []func(context.Context) ([]importItem, []string, error){
		tenant.importIdentities, tenant.importOutposts, tenant.importCredentials, tenant.importConfigurations,
	} {
		found, notes, err := list(ctx)
		if err != nil {
			return err
		}
		items, leftOut = append(items, found...), append(leftOut, notes...)
	}
	leftOut = append(leftOut, "Custom rules, because Subimage has no list of them. To import one, use its ID.",
		"Destination routes, because this command works with the viewer role, and reading a route needs the operator role. To import one, use its ID.",
		"Notification settings, because reading them needs the admin role. To import them, use the ID settings.")

	var text bytes.Buffer
	fmt.Fprintf(&text, "# Items in %s.\n# Delete the blocks of the items that Terraform shouldn't manage.\n", connection.Endpoint())
	taken := map[string]bool{}
	for _, item := range items {
		fmt.Fprintf(&text, "\n# %s\nimport {\n  to = %s\n  id = %s\n}\n", item.about, importAddress(item, taken), importString(item.id))
	}
	text.WriteString("\n# Left out:\n")
	for _, note := range leftOut {
		fmt.Fprintf(&text, "# - %s\n", note)
	}
	_, err = out.Write(text.Bytes())
	return err
}

func (t *tenant) importIdentities(ctx context.Context) ([]importItem, []string, error) {
	found, err := t.OutpostsListOutpostIdentitiesWithResponse(ctx)
	if client.HasCode(err, "outpost_identities_not_configured") {
		return nil, []string{"Outpost identities, because your tenant doesn't have them."}, nil
	}
	if err == nil && found.JSON200 == nil {
		err = errOutpostAnswer
	}
	if err == nil && found.JSON200.Items == nil {
		err = errImportOldList
	}
	if err != nil {
		return nil, nil, importError("outpost identities", err)
	}
	var items []importItem
	for _, identity := range found.JSON200.Items {
		items = append(items, importItem{"subimage_outpost_identity", identity.Name, identity.Id, "Identity " + strconv.Quote(identity.Name)})
	}
	return items, nil, nil
}

func (t *tenant) importOutposts(ctx context.Context) ([]importItem, []string, error) {
	var items []importItem
	var notes []string
	for outpost, err := range client.All(func(limit, offset int) (client.Page[api.OutpostResponse], error) {
		page, err := t.ConfigurationsListConfigurationOutpostsWithResponse(ctx, &api.ConfigurationsListConfigurationOutpostsParams{Limit: &limit, Offset: &offset})
		if err != nil {
			return client.Page[api.OutpostResponse]{}, err
		}
		if page.JSON200 == nil {
			return client.Page[api.OutpostResponse]{}, errOutpostAnswer
		}
		return client.Page[api.OutpostResponse]{Items: page.JSON200.Items, Total: page.JSON200.TotalCount}, nil
	}) {
		if err != nil {
			return nil, nil, importError("outposts", err)
		}
		item := importItem{"subimage_outpost", strings.TrimSuffix(outpost.Hostname, "-outpost"), outpost.OutpostId, "Outpost " + strconv.Quote(outpost.Hostname)}
		target, err := outpost.Target.Get()
		if err != nil {
			notes = append(notes, item.about+", because Subimage doesn't know what it reaches. Choose that in Subimage, and then run this command again.")
			continue
		}
		if kind, err := target.Discriminator(); err != nil || outpostTargets[kind] == "" {
			notes = append(notes, item.about+", because this version of the provider doesn't know the kind of its target.")
			continue
		}
		if cluster, err := target.AsSelfManagedClusterTarget(); err == nil && cluster.Name != "" {
			item.name = cluster.Name
		}
		items = append(items, item)
	}
	return items, notes, nil
}

func (t *tenant) importCredentials(ctx context.Context) ([]importItem, []string, error) {
	types, err := t.CredentialsListCredentialTypesWithResponse(ctx)
	if err == nil && types.JSON200 == nil {
		err = errCredentialAnswer
	}
	if err == nil && types.JSON200.Items == nil {
		err = errImportOldList
	}
	if err != nil {
		return nil, nil, importError("credential types", err)
	}
	supported := map[string]bool{}
	for _, credentialType := range types.JSON200.Items {
		supported[credentialType.Id] = credentialType.Acquisition != api.CredentialTypeResponseAcquisitionRedirect
	}
	var items []importItem
	leftOut := map[string]int{}
	for credential, err := range client.All(func(limit, offset int) (client.Page[api.CredentialResponse], error) {
		page, err := t.CredentialsListCredentialsWithResponse(ctx, &api.CredentialsListCredentialsParams{Limit: &limit, Offset: &offset})
		if err != nil {
			return client.Page[api.CredentialResponse]{}, err
		}
		if page.JSON200 == nil {
			return client.Page[api.CredentialResponse]{}, errCredentialAnswer
		}
		return client.Page[api.CredentialResponse]{Items: page.JSON200.Items, Total: page.JSON200.TotalCount}, nil
	}) {
		if err != nil {
			return nil, nil, importError("credentials", err)
		}
		if !supported[credential.TypeId] {
			leftOut[credential.TypeId]++
			continue
		}
		item := importItem{"subimage_credential", credential.TypeId, credential.CredentialId, "Credential of the type " + credential.TypeId}
		if name := credentialText(credential.Name).ValueString(); name != "" {
			item.name = name
			item.about = "Credential " + strconv.Quote(name) + " of the type " + credential.TypeId
		}
		items = append(items, item)
	}
	return items, importNotes(leftOut, "Credentials of the type %s (%d), which somebody connects in Subimage. To use one, read it with the subimage_credential data source."), nil
}

func (t *tenant) importConfigurations(ctx context.Context) ([]importItem, []string, error) {
	var items []importItem
	leftOut := map[string]int{}
	for configuration, err := range client.All(func(limit, offset int) (client.Page[api.ConfigurationResponse], error) {
		page, err := t.ConfigurationsListConfigurationsWithResponse(ctx, &api.ConfigurationsListConfigurationsParams{Limit: &limit, Offset: &offset})
		if err != nil {
			return client.Page[api.ConfigurationResponse]{}, err
		}
		if page.JSON200 == nil {
			return client.Page[api.ConfigurationResponse]{}, errOutpostAnswer
		}
		return client.Page[api.ConfigurationResponse]{Items: page.JSON200.Items, Total: page.JSON200.TotalCount}, nil
	}) {
		if err != nil {
			return nil, nil, importError("configurations", err)
		}
		if _, supported := configurationTypes[configuration.TypeId]; !supported {
			leftOut[configuration.TypeId]++
			continue
		}
		item := importItem{"subimage_configuration", configuration.TypeId, configuration.ConfigurationId, "Configuration of the type " + configuration.TypeId}
		// A configuration has no name. When it reads one cluster, that names it best.
		if clusters := slices.Collect(maps.Keys(outpostsOf(&configuration))); len(clusters) == 1 && configurationTypes[configuration.TypeId].clusterOutposts {
			item.name = clusters[0]
		}
		items = append(items, item)
	}
	return items, importNotes(leftOut, "Configurations of the type %s (%d), which this version of the provider can't manage."), nil
}

func importNotes(counts map[string]int, format string) []string {
	var notes []string
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		notes = append(notes, fmt.Sprintf(format, name, counts[name]))
	}
	return notes
}

// errImportOldList is for a tenant from before a list was called items. Without it, the
// list would look empty.
var errImportOldList = errors.New("the list has an old form")

func importError(list string, err error) error {
	var refusal *client.Error
	if errors.Is(err, errImportOldList) || errors.As(err, &refusal) && refusal.StatusCode == http.StatusNotFound {
		return fmt.Errorf("can't list the %s, because your tenant doesn't have the list that the provider needs. Check that SUBIMAGE_ENDPOINT is your tenant's address. If it is, ask Subimage support to update your tenant", list)
	}
	return fmt.Errorf("can't list the %s: %w", list, err)
}

var notInImportLabel = regexp.MustCompile(`[^a-z0-9]+`)

// importAddress makes an address that no earlier item has.
func importAddress(item importItem, taken map[string]bool) string {
	label := strings.Trim(notInImportLabel.ReplaceAllString(strings.ToLower(item.name), "_"), "_")
	if label == "" || label[0] <= '9' {
		label = "_" + label
	}
	address := item.resource + "." + label
	for number := 2; taken[address]; number++ {
		address = fmt.Sprintf("%s.%s_%d", item.resource, label, number)
	}
	taken[address] = true
	return address
}

// importString writes text as a Terraform string that has no template in it.
func importString(text string) string {
	return strings.NewReplacer("${", "$${", "%{", "%%{").Replace(strconv.Quote(text))
}
