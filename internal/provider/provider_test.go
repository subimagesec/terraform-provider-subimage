package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestProviderMetadata(t *testing.T) {
	p := New("1.2.3")()
	var response provider.MetadataResponse

	p.Metadata(context.Background(), provider.MetadataRequest{}, &response)

	if response.TypeName != "subimage" {
		t.Errorf("provider type name = %q, want %q", response.TypeName, "subimage")
	}
	if response.Version != "1.2.3" {
		t.Errorf("provider version = %q, want %q", response.Version, "1.2.3")
	}
}

func TestProviderSchema(t *testing.T) {
	server := providerserver.NewProtocol6(New("test")())()
	response, err := server.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}

	for _, diagnostic := range response.Diagnostics {
		if diagnostic.Severity == tfprotov6.DiagnosticSeverityError {
			t.Errorf("provider schema: %s: %s", diagnostic.Summary, diagnostic.Detail)
		}
	}
	if response.Provider == nil || response.Provider.Block == nil {
		t.Fatal("provider schema is missing its configuration block")
	}
}

func TestProviderSettings(t *testing.T) {
	complete := map[string]string{
		"SUBIMAGE_ENDPOINT": "https://example.subimage.io", "SUBIMAGE_CLIENT_ID": "id", "SUBIMAGE_CLIENT_SECRET": "secret",
	}
	for name, test := range map[string]struct {
		environment map[string]string
		block       map[string]any
		want        []string
	}{
		"from the environment":           {complete, nil, nil},
		"from the block":                 {nil, map[string]any{"endpoint": "https://example.subimage.io", "client_id": "id", "client_secret": "secret"}, nil},
		"the block wins":                 {map[string]string{"SUBIMAGE_ENDPOINT": "not an address", "SUBIMAGE_CLIENT_ID": "id", "SUBIMAGE_CLIENT_SECRET": "secret"}, map[string]any{"endpoint": "https://example.subimage.io"}, nil},
		"nothing is set":                 {nil, nil, []string{"Missing endpoint", "Missing client_id", "Missing client_secret"}},
		"a value from another resource":  {complete, map[string]any{"client_secret": tftypes.UnknownValue}, []string{"Value isn't known yet"}},
		"an endpoint without encryption": {complete, map[string]any{"endpoint": "http://example.subimage.io"}, []string{"Can't configure the Subimage provider"}},
		"a token URL without encryption": {complete, map[string]any{"token_url": "http://example.com"}, []string{"Can't configure the Subimage provider"}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, variable := range []string{"SUBIMAGE_ENDPOINT", "SUBIMAGE_CLIENT_ID", "SUBIMAGE_CLIENT_SECRET", "SUBIMAGE_TOKEN_URL"} {
				t.Setenv(variable, test.environment[variable])
			}

			got := configure(t, test.block)

			if strings.Join(got, "; ") != strings.Join(test.want, "; ") {
				t.Errorf("errors = %q, want %q", got, test.want)
			}
		})
	}
}

// configure sends a provider block as Terraform does, and returns the summary of
// each error.
func configure(t *testing.T, block map[string]any) []string {
	t.Helper()
	attributes, values := map[string]tftypes.Type{}, map[string]tftypes.Value{}
	for _, name := range []string{"endpoint", "client_id", "client_secret", "token_url"} {
		attributes[name] = tftypes.String
		values[name] = tftypes.NewValue(tftypes.String, block[name])
	}
	object := tftypes.Object{AttributeTypes: attributes}
	config, err := tfprotov6.NewDynamicValue(object, tftypes.NewValue(object, values))
	if err != nil {
		t.Fatal(err)
	}
	server := providerserver.NewProtocol6(New("test")())()
	response, err := server.ConfigureProvider(context.Background(), &tfprotov6.ConfigureProviderRequest{Config: &config})
	if err != nil {
		t.Fatal(err)
	}
	var summaries []string
	for _, diagnostic := range response.Diagnostics {
		summaries = append(summaries, diagnostic.Summary)
	}
	return summaries
}
