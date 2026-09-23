package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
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
