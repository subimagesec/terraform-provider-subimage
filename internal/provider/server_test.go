package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func newTestServer() (tfprotov6.ProviderServer, error) { return NewServer("test")(), nil }

func TestTerraformWarnsAboutADeprecatedOperation(t *testing.T) {
	const summary = "Upgrade the Subimage provider by June 30, 2027"
	const detail = "Version test of the provider uses a part of the Subimage API that stops working after June 30, 2027. Upgrade to the newest version of the provider before then."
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

			diagnostics, err := run(server, item, credential)
			if err != nil {
				t.Fatal(err)
			}

			errors, warnings := 0, 0
			for _, diagnostic := range diagnostics {
				switch {
				case diagnostic.Severity == tfprotov6.DiagnosticSeverityError:
					errors++
				case diagnostic.Summary == summary && diagnostic.Detail == detail:
					warnings++
				}
			}
			// A plan only asks whether the tenant has the operation, and a refusal says that it does.
			wantErrors := 1
			if step == "plan" {
				wantErrors = 0
			}
			if warnings != 1 || errors != wantErrors || len(diagnostics) != warnings+errors {
				t.Errorf("diagnostics = %s, want one warning and %d errors", texts(diagnostics), wantErrors)
			}
		})
	}
}

func texts(diagnostics []*tfprotov6.Diagnostic) (all []string) {
	for _, diagnostic := range diagnostics {
		all = append(all, fmt.Sprintf("%s: %s: %s", diagnostic.Severity, diagnostic.Summary, diagnostic.Detail))
	}
	return all
}

// deprecatedTenant returns a provider that is connected to a tenant where every
// operation is deprecated and refused, and an item of a resource and of a data source.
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
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"success":false,"error":"forbidden","message":"Not allowed","details":null}`))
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
