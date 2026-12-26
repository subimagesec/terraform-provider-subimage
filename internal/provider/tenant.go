package provider

import (
	"context"
	"fmt"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"golang.org/x/sync/singleflight"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// tenant is what the provider hands to each resource and data source.
type tenant struct {
	*client.Client

	// Terraform runs many operations at once. Those that need the same answer share
	// one request for it.
	running singleflight.Group
	lists   sync.Map
	forms   sync.Map
}

func newTenant(api *client.Client) *tenant {
	return &tenant{Client: api}
}

// tenantAttribute goes into every resource, for checkState to compare.
func tenantAttribute() schema.StringAttribute {
	return schema.StringAttribute{
		Computed:            true,
		MarkdownDescription: "Address of the tenant that holds this item.",
		PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
	}
}

// checkState stops when the state belongs to another tenant. Its IDs don't exist
// in this one, so Terraform would forget every item and create it again here.
// Call it before each read, update, and delete. An import has no address yet.
func (t *tenant) checkState(address types.String) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	if address.IsNull() || address.IsUnknown() || address.ValueString() == t.Endpoint() {
		return diagnostics
	}
	diagnostics.AddError("The state belongs to another tenant",
		fmt.Sprintf("This item is in %s, and the provider is set to %s. Point the provider at the first address, or use a separate state for each tenant.", address.ValueString(), t.Endpoint()))
	return diagnostics
}

// checkVersion stops when the tenant runs a version of Subimage without the list
// that a resource needs. Call it when a resource plans and before it reads. Only
// the first call for each list sends a request.
func (t *tenant) checkVersion(ctx context.Context, list string) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	answer, err, _ := t.running.Do(list, func() (any, error) {
		if answer, known := t.lists.Load(list); known {
			return answer, nil
		}
		found, err := t.HasList(ctx, list)
		if err == nil {
			t.lists.Store(list, found)
		}
		return found, err
	})
	switch {
	case err != nil:
		diagnostics.AddError("Can't reach Subimage", err.Error())
	case answer != true:
		diagnostics.AddError("Your tenant needs a newer version of Subimage",
			fmt.Sprintf("%s doesn't have %s, which this resource needs. Nothing was changed. Check that endpoint is your tenant's address. If it is, ask Subimage support to update your tenant, or use an older version of this provider.", t.Endpoint(), list))
	}
	return diagnostics
}
