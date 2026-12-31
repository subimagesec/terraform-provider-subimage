package provider

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func newTestServer() (tfprotov6.ProviderServer, error) { return NewServer("test")(), nil }

func TestTerraformWarnsAboutADeprecatedOperation(t *testing.T) {
	const warning = "Version test of the Subimage provider uses a part of the Subimage API that stops working after June 30, 2027. Upgrade to the newest version of the provider before then."
	// Each step of Terraform calls the API. What the answer says doesn't matter here:
	// the warning also has to come with an error.
	for step, run := range map[string]func(server tfprotov6.ProviderServer, item, credential *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, error){
		"read": func(server tfprotov6.ProviderServer, item, _ *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, error) {
			response, err := server.ReadResource(t.Context(), &tfprotov6.ReadResourceRequest{TypeName: "subimage_custom_rule", CurrentState: item})
			return response.Diagnostics, err
		},
		"plan": func(server tfprotov6.ProviderServer, item, _ *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, error) {
			response, err := server.PlanResourceChange(t.Context(), &tfprotov6.PlanResourceChangeRequest{TypeName: "subimage_custom_rule", PriorState: item, ProposedNewState: item, Config: item})
			return response.Diagnostics, err
		},
		"apply": func(server tfprotov6.ProviderServer, item, _ *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, error) {
			response, err := server.ApplyResourceChange(t.Context(), &tfprotov6.ApplyResourceChangeRequest{TypeName: "subimage_custom_rule", PriorState: item, PlannedState: item, Config: item})
			return response.Diagnostics, err
		},
		"data source": func(server tfprotov6.ProviderServer, _, credential *tfprotov6.DynamicValue) ([]*tfprotov6.Diagnostic, error) {
			response, err := server.ReadDataSource(t.Context(), &tfprotov6.ReadDataSourceRequest{TypeName: "subimage_credential", Config: credential})
			return response.Diagnostics, err
		},
	} {
		t.Run(step, func(t *testing.T) {
			server, item, credential := deprecatedTenant(t)
			for attempt, want := range []int{1, 0} {
				diagnostics, err := run(server, item, credential)
				if err != nil {
					t.Fatal(err)
				}
				var warnings []string
				for _, diagnostic := range diagnostics {
					if diagnostic.Severity == tfprotov6.DiagnosticSeverityWarning {
						warnings = append(warnings, diagnostic.Detail)
					}
				}
				if !slices.Equal(warnings, slices.Repeat([]string{warning}, want)) {
					t.Errorf("attempt %d: warnings = %q, want the warning %d times", attempt+1, warnings, want)
				}
			}
		})
	}
}

// deprecatedTenant returns a provider that is connected to a tenant where every
// operation is deprecated, and an item of a resource and of a data source.
func deprecatedTenant(t *testing.T) (server tfprotov6.ProviderServer, rule, credential *tfprotov6.DynamicValue) {
	t.Helper()
	tenant := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/oauth2/token" {
			_, _ = w.Write([]byte(`{"access_token":"token","token_type":"bearer","expires_in":3600}`))
			return
		}
		w.Header().Set("Deprecation", "@1798761600")
		w.Header().Set("Sunset", "Wed, 30 Jun 2027 23:59:59 GMT")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(tenant.Close)
	t.Setenv("SUBIMAGE_TOKEN_URL", tenant.URL+"/oauth2/token")

	server = NewServer("test")()
	schemas, err := server.GetProviderSchema(t.Context(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	value := func(schema *tfprotov6.Schema, known map[string]string) *tfprotov6.DynamicValue {
		object := schema.ValueType().(tftypes.Object)
		values := map[string]tftypes.Value{}
		for name, kind := range object.AttributeTypes {
			values[name] = tftypes.NewValue(kind, nil)
			if text, ok := known[name]; ok {
				values[name] = tftypes.NewValue(kind, text)
			}
		}
		encoded, err := tfprotov6.NewDynamicValue(object, tftypes.NewValue(object, values))
		if err != nil {
			t.Fatal(err)
		}
		return &encoded
	}
	settings := value(schemas.Provider, map[string]string{"endpoint": tenant.URL, "client_id": "id", "client_secret": "secret"})
	if _, err := server.ConfigureProvider(t.Context(), &tfprotov6.ConfigureProviderRequest{Config: settings}); err != nil {
		t.Fatal(err)
	}
	return server, value(schemas.ResourceSchemas["subimage_custom_rule"], map[string]string{"id": "rule-1"}),
		value(schemas.DataSourceSchemas["subimage_credential"], map[string]string{"id": "credential-1"})
}
