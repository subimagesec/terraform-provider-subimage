package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// server adds a warning to Terraform's output when the provider calls a deprecated
// operation of the API. It does so here, because every resource and data source
// answers Terraform through it.
type server struct {
	tfprotov6.ProviderServer
	provider *Provider
}

// NewServer returns what Terraform talks to.
func NewServer(version string) func() tfprotov6.ProviderServer {
	return func() tfprotov6.ProviderServer {
		provider := &Provider{version: version}
		return &server{ProviderServer: providerserver.NewProtocol6(provider)(), provider: provider}
	}
}

func (s *server) ReadResource(ctx context.Context, request *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	response, err := s.ProviderServer.ReadResource(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings()...)
	}
	return response, err
}

func (s *server) PlanResourceChange(ctx context.Context, request *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	response, err := s.ProviderServer.PlanResourceChange(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings()...)
	}
	return response, err
}

func (s *server) ApplyResourceChange(ctx context.Context, request *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	response, err := s.ProviderServer.ApplyResourceChange(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings()...)
	}
	return response, err
}

func (s *server) ReadDataSource(ctx context.Context, request *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	response, err := s.ProviderServer.ReadDataSource(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings()...)
	}
	return response, err
}

func (s *server) warnings() []*tfprotov6.Diagnostic {
	tenant := s.provider.tenant.Load()
	if tenant == nil {
		return nil
	}
	var warnings []*tfprotov6.Diagnostic
	for _, sunset := range tenant.NewSunsets() {
		end := "will stop working"
		if !sunset.IsZero() {
			end = "stops working after " + sunset.UTC().Format("January 2, 2006")
		}
		warnings = append(warnings, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityWarning,
			Summary:  "The provider will need an upgrade",
			Detail:   fmt.Sprintf("Version %s of the Subimage provider uses a part of the Subimage API that %s. Upgrade to the newest version of the provider before then.", s.provider.version, end),
		})
	}
	return warnings
}
