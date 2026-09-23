package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/subimagesec/terraform-provider-subimage/internal/client"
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
	for _, attribute := range response.Provider.Block.Attributes {
		if attribute.Name == "client_secret" && !attribute.Sensitive {
			t.Error("client_secret must be sensitive")
		}
	}
	if response.ResourceSchemas["subimage_custom_rule"] == nil {
		t.Error("custom-rule resource is not registered")
	}
}

func TestProviderConfiguration(t *testing.T) {
	for _, mode := range []string{"environment", "explicit overrides environment", "default auth", "missing", "empty overrides environment", "unknown overrides environment", "invalid URL"} {
		t.Run(mode, func(t *testing.T) {
			api := newRuleAPI(t)
			t.Setenv("SUBIMAGE_BASE_URL", api.URL)
			t.Setenv("SUBIMAGE_AUTH_URL", api.URL)
			t.Setenv("SUBIMAGE_CLIENT_ID", "synthetic-client")
			t.Setenv("SUBIMAGE_CLIENT_SECRET", "synthetic-secret")
			model := providerModel{
				BaseURL: types.StringNull(), AuthURL: types.StringNull(),
				ClientID: types.StringNull(), ClientSecret: types.StringNull(),
			}
			wantError := ""
			switch mode {
			case "explicit overrides environment":
				model = providerModel{
					BaseURL: types.StringValue(api.URL), AuthURL: types.StringValue(api.URL),
					ClientID: types.StringValue("synthetic-client"), ClientSecret: types.StringValue("synthetic-secret"),
				}
				for _, key := range []string{"SUBIMAGE_BASE_URL", "SUBIMAGE_AUTH_URL", "SUBIMAGE_CLIENT_ID", "SUBIMAGE_CLIENT_SECRET"} {
					t.Setenv(key, "invalid-environment-value")
				}
			case "default auth":
				t.Setenv("SUBIMAGE_AUTH_URL", "")
			case "missing":
				t.Setenv("SUBIMAGE_CLIENT_SECRET", "")
				wantError = "Missing provider configuration"
			case "empty overrides environment":
				model.ClientSecret = types.StringValue("")
				wantError = "Missing provider configuration"
			case "unknown overrides environment":
				model.ClientSecret = types.StringUnknown()
				wantError = "Unknown provider configuration"
			case "invalid URL":
				model.BaseURL = types.StringValue("https://synthetic-secret@example.invalid/api")
				wantError = "Invalid provider configuration"
			}
			response := configureProvider(t, model)
			if api.exchanges != 0 {
				t.Fatal("Configure must not make network requests")
			}
			if wantError != "" {
				var details string
				for _, diagnostic := range response.Diagnostics {
					details += diagnostic.Summary() + ": " + diagnostic.Detail() + "\n"
				}
				if !response.Diagnostics.HasError() || !strings.Contains(details, wantError) {
					t.Fatalf("diagnostics = %s, want %s", details, wantError)
				}
				if strings.Contains(details, "synthetic-secret") {
					t.Fatal("diagnostic exposed a secret")
				}
				return
			}
			if response.Diagnostics.HasError() {
				t.Fatal(response.Diagnostics)
			}
			configured, ok := response.ResourceData.(*client.Client)
			if !ok {
				t.Fatal("configured client was not provided to resources")
			}
			if mode != "default auth" {
				_, err := configured.GetCustomRule(t.Context(), "absent-rule")
				if !client.IsNotFound(err) {
					t.Fatalf("configured request = %v, want not found", err)
				}
			}
		})
	}
}

func configureProvider(t *testing.T, model providerModel) provider.ConfigureResponse {
	t.Helper()
	p := New("test")()
	var schema provider.SchemaResponse
	p.Schema(t.Context(), provider.SchemaRequest{}, &schema)
	value, diagnostics := types.ObjectValueFrom(t.Context(), map[string]attr.Type{
		"base_url": types.StringType, "auth_url": types.StringType,
		"client_id": types.StringType, "client_secret": types.StringType,
	}, model)
	if diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	raw, err := value.ToTerraformValue(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var response provider.ConfigureResponse
	p.Configure(t.Context(), provider.ConfigureRequest{Config: tfsdk.Config{Raw: raw, Schema: schema.Schema}}, &response)
	return response
}
