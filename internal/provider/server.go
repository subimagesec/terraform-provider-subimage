package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// server adds a warning to Terraform's output when the provider calls a deprecated
// operation of the API. It does so here, because every resource and data source
// answers Terraform through it.
type server struct {
	tfprotov6.ProviderServer
	version string
}

// NewServer returns what Terraform talks to.
func NewServer(version string) func() tfprotov6.ProviderServer {
	return func() tfprotov6.ProviderServer {
		return &server{ProviderServer: providerserver.NewProtocol6(&Provider{version: version})(), version: version}
	}
}

func (s *server) ReadResource(ctx context.Context, request *tfprotov6.ReadResourceRequest) (*tfprotov6.ReadResourceResponse, error) {
	ctx, sunsets := client.CollectSunsets(ctx)
	response, err := s.ProviderServer.ReadResource(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings(sunsets)...)
	}
	return response, err
}

func (s *server) PlanResourceChange(ctx context.Context, request *tfprotov6.PlanResourceChangeRequest) (*tfprotov6.PlanResourceChangeResponse, error) {
	ctx, sunsets := client.CollectSunsets(ctx)
	response, err := s.ProviderServer.PlanResourceChange(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings(sunsets)...)
	}
	return response, err
}

func (s *server) ApplyResourceChange(ctx context.Context, request *tfprotov6.ApplyResourceChangeRequest) (*tfprotov6.ApplyResourceChangeResponse, error) {
	ctx, sunsets := client.CollectSunsets(ctx)
	response, err := s.ProviderServer.ApplyResourceChange(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings(sunsets)...)
	}
	return response, err
}

func (s *server) ReadDataSource(ctx context.Context, request *tfprotov6.ReadDataSourceRequest) (*tfprotov6.ReadDataSourceResponse, error) {
	ctx, sunsets := client.CollectSunsets(ctx)
	response, err := s.ProviderServer.ReadDataSource(ctx, request)
	if response != nil {
		response.Diagnostics = append(response.Diagnostics, s.warnings(sunsets)...)
	}
	return response, err
}

// warnings returns the same text for every resource, because Terraform shows warnings
// with the same summary as one. The date is in the summary, so that it never hides an
// earlier date behind a later one.
func (s *server) warnings(sunsets *client.Sunsets) []*tfprotov6.Diagnostic {
	var warnings []*tfprotov6.Diagnostic
	for _, date := range sunsets.Dates() {
		summary, end := "Upgrade the Subimage provider soon", "will stop working"
		if !date.IsZero() {
			day := date.UTC().Format("January 2, 2006")
			summary, end = "Upgrade the Subimage provider by "+day, "stops working after "+day
		}
		warnings = append(warnings, &tfprotov6.Diagnostic{
			Severity: tfprotov6.DiagnosticSeverityWarning,
			Summary:  summary,
			Detail:   fmt.Sprintf("Version %s of the provider uses a part of the Subimage API that %s. Upgrade to the newest version of the provider before then.", s.version, end),
		})
	}
	return warnings
}
