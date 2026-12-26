package provider

import (
	"context"
	"errors"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// Both outpost resources need this list. It's newer than the identities, so a
// tenant that has it has those too.
const outpostList = "/api/configurations/outposts"

// errOutpostAnswer is for a success with another status than the API's description
// has. The generated client then has no body to give.
var errOutpostAnswer = errors.New("the endpoint gave an answer that this version of the provider doesn't know, so it can't tell what happened. Check that endpoint is your tenant's address, and update the provider")

// outpostTenant holds what both outpost resources share.
type outpostTenant struct {
	tenant *tenant
}

func (o *outpostTenant) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform also calls Configure before it has configured the provider.
	o.tenant, _ = request.ProviderData.(*tenant)
}

// outpostTenantID returns the ID that starts the hostname of each outpost.
func (o *outpostTenant) outpostTenantID(ctx context.Context) (string, error) {
	setup, err := o.tenant.ConfigurationsGetOutpostSetupWithResponse(ctx, &api.ConfigurationsGetOutpostSetupParams{})
	if err == nil && setup.JSON200 == nil {
		err = errOutpostAnswer
	}
	if err != nil {
		return "", err
	}
	return setup.JSON200.TenantId, nil
}

// outpostHostname is the name that the outpost gives itself when it starts.
func outpostHostname(tenantID, name string) string {
	return tenantID + "-" + name + "-outpost"
}

// addOutpostError adds what to do about a refusal, by its code.
func addOutpostError(diagnostics *diag.Diagnostics, summary string, err error, advice map[string]string) {
	detail := err.Error()
	var refusal *client.Error
	if errors.As(err, &refusal) && advice[refusal.Code] != "" {
		detail += "\n\n" + advice[refusal.Code]
	}
	diagnostics.AddError(summary, detail)
}

// addOutpostCreateError is addOutpostError for a create, which can have worked
// although it failed.
func addOutpostCreateError(diagnostics *diag.Diagnostics, summary string, err error, advice map[string]string, find string) {
	if client.MayHaveApplied(err) {
		diagnostics.AddError(summary, err.Error()+"\n\nSubimage may have created it anyway. "+find+" If it's there, import it. If it isn't, apply again.")
		return
	}
	addOutpostError(diagnostics, summary, err, advice)
}

// outpostCheck refuses values that the API would refuse, or would save in another
// spelling than the configuration has.
type outpostCheck struct {
	accepts func(string) bool
	problem string
}

func outpostPattern(pattern *regexp.Regexp, problem string) outpostCheck {
	return outpostCheck{pattern.MatchString, problem}
}

func (c outpostCheck) Description(context.Context) string { return "The value " + c.problem + "." }

func (c outpostCheck) MarkdownDescription(ctx context.Context) string { return c.Description(ctx) }

func (c outpostCheck) ValidateString(ctx context.Context, request validator.StringRequest, response *validator.StringResponse) {
	if request.ConfigValue.IsNull() || request.ConfigValue.IsUnknown() || c.accepts(request.ConfigValue.ValueString()) {
		return
	}
	// The value stays out of the message, because an address can hold a password.
	response.Diagnostics.AddAttributeError(request.Path, "Invalid "+request.Path.String(), c.Description(ctx))
}
