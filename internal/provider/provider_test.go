package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
)

func TestProviderSchema(t *testing.T) {
	p := New("test")()
	var response provider.SchemaResponse

	p.Schema(context.Background(), provider.SchemaRequest{}, &response)

	if response.Diagnostics.HasError() {
		t.Fatalf("provider schema returned errors: %s", response.Diagnostics)
	}
}
