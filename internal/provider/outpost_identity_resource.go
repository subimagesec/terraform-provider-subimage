package provider

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// The Helm chart's service account, when the release is named subimage-outpost.
const defaultOutpostSubject = "system:serviceaccount:subimage-outpost:subimage-outpost"

var (
	_ resource.ResourceWithConfigure   = (*outpostIdentityResource)(nil)
	_ resource.ResourceWithImportState = (*outpostIdentityResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*outpostIdentityResource)(nil)
)

type outpostIdentityResource struct {
	outpostTenant
}

type outpostIdentityModel struct {
	Tenant          types.String `tfsdk:"tenant"`
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Issuer          types.String `tfsdk:"issuer"`
	Subject         types.String `tfsdk:"subject"`
	Audience        types.String `tfsdk:"audience"`
	Tag             types.String `tfsdk:"tag"`
	OutpostTenantID types.String `tfsdk:"outpost_tenant_id"`
	OutpostHostname types.String `tfsdk:"outpost_hostname"`
}

// Subimage refuses an IP address in each of its spellings, such as 127.1 and 0x7f.1.
var endsInNumber = regexp.MustCompile(`(^|\.)([0-9]+|0[xX][0-9a-fA-F]*)\.?$`)

// A changed issuer replaces the identity, and Terraform deletes the old one first. So
// a plan has to refuse each issuer that the create would refuse.
var outpostIssuerCheck = outpostCheck{
	func(issuer string) bool {
		address, err := url.Parse(strings.TrimSpace(issuer))
		if err != nil || address.Scheme != "https" || address.User != nil || utf8.RuneCountInString(issuer) > 500 || strings.ContainsAny(issuer, "?#*") {
			return false
		}
		if port := address.Port(); port != "" {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return false
			}
		}
		host := address.Hostname()
		return host != "" && !strings.Contains(host, ":") && !endsInNumber.MatchString(host)
	},
	"must be an https:// address with a host name, not an IP address, and have up to 500 characters. It can't have a user name, a password, a query, a fragment, or a wildcard",
}

func newOutpostIdentityResource() resource.Resource { return &outpostIdentityResource{} }

func (r *outpostIdentityResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_outpost_identity"
}

func (r *outpostIdentityResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	computed := func(description string) schema.StringAttribute {
		return schema.StringAttribute{
			Computed:            true,
			MarkdownDescription: description,
			PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		}
	}
	response.Schema = schema.Schema{
		MarkdownDescription: "A workload identity, which lets an outpost sign in with a short-lived token from its own platform instead of a stored secret.\n\n" +
			"An identity can't be edited, so each change replaces it and gives it a new client ID. An outpost that is already connected stays connected until it restarts. Don't set `create_before_destroy`: two identities can't have the same name.\n\n" +
			"Deleting a `subimage_outpost` keeps the identity that it signs in with, except on an older version of Subimage.\n\n" +
			"The API client needs the admin role to apply, and the viewer role to plan.",
		Attributes: map[string]schema.Attribute{
			"tenant": tenantAttribute(),
			"id":     computed("Client ID of the identity. The Helm chart takes it as `outpost.workloadIdentity.clientId`."),
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Short name of the outpost, such as `prod`, unique in your tenant. It can have up to 40 lowercase letters, digits, and hyphens. The Helm chart takes it as `outpost.name`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{outpostPattern(regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`),
					"must have 1 to 40 lowercase letters, digits, and hyphens, and can't start with a hyphen")},
			},
			"issuer": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Address of the OIDC issuer that signs the outpost's tokens, such as a cluster's OIDC issuer. Subimage reads its discovery document when it creates the identity, so the issuer must be public. It must be an `https://` address with a host name, and without a user name, a query, or a fragment.",
				Validators:          []validator.String{outpostIssuerCheck},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(
					func(_ context.Context, request planmodifier.StringRequest, response *stringplanmodifier.RequiresReplaceIfFuncResponse) {
						// An import saves the spelling that the discovery document has.
						response.RequiresReplace = strings.TrimRight(request.PlanValue.ValueString(), "/") != strings.TrimRight(request.StateValue.ValueString(), "/")
					},
					"A trailing slash doesn't change the issuer.", "A trailing slash doesn't change the issuer.")},
			},
			"subject": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultOutpostSubject),
				MarkdownDescription: "The `sub` claim of the outpost's tokens. Defaults to `" + defaultOutpostSubject + "`, which is the Helm chart's service account when the chart's `serviceAccount.name` is `subimage-outpost`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{outpostPattern(regexp.MustCompile(`^[^\s*]{1,256}$`),
					"must have 1 to 256 characters, without spaces or wildcards")},
			},
			"audience":          computed("Audience of the outpost's tokens. The Helm chart uses the same one by default."),
			"tag":               computed("Tailscale tag that the outpost registers with."),
			"outpost_tenant_id": computed("Your tenant's ID. The Helm chart takes it as `outpost.tenantId`."),
			"outpost_hostname":  computed("Machine name that the outpost registers with. Use it as the `hostname` of a `subimage_outpost`."),
		},
	}
}

func (r *outpostIdentityResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, outpostList)...)
	if response.Diagnostics.HasError() || request.Plan.Raw.IsNull() || !request.State.Raw.IsNull() {
		return
	}
	// The plan already knows the hostname. If it didn't, replacing an identity would
	// look like a new name for the outpost.
	var name types.String
	response.Diagnostics.Append(request.Plan.GetAttribute(ctx, path.Root("name"), &name)...)
	tenantID, err := r.outpostTenantID(ctx)
	if err != nil {
		response.Diagnostics.AddError("Can't read the outpost settings of the tenant", err.Error())
		return
	}
	response.Diagnostics.Append(response.Plan.SetAttribute(ctx, path.Root("outpost_tenant_id"), tenantID)...)
	if !name.IsUnknown() {
		response.Diagnostics.Append(response.Plan.SetAttribute(ctx, path.Root("outpost_hostname"), outpostHostname(tenantID, name.ValueString()))...)
	}
}

func (r *outpostIdentityResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var model outpostIdentityModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	created, err := r.tenant.OutpostsCreateOutpostIdentityWithResponse(ctx,
		&api.OutpostsCreateOutpostIdentityParams{IdempotencyKey: client.NewIdempotencyKey()},
		api.OutpostIdentityCreateRequest{Name: model.Name.ValueString(), Issuer: model.Issuer.ValueString(), Subject: model.Subject.ValueString()})
	if err == nil && created.JSON201 == nil {
		err = errOutpostAnswer
	}
	if err != nil {
		addOutpostCreateError(&response.Diagnostics, "Can't create the outpost identity", err, map[string]string{
			"issuer_unreachable": "Subimage reads the issuer's discovery document before it trusts the issuer. The issuer of a new cluster can take a few minutes to answer, so wait, and then apply again. If it still fails, check that the address is right and that it's public.",
			"issuer_invalid":     "Set issuer to the public https:// address of the OIDC issuer.",
			"issuer_mismatch":    "Set issuer to the exact address that the discovery document declares.",
			"identity_rejected":  "Check issuer and subject.",
			"name_taken":         "Choose another name, or import the identity that has this one. To find its client ID in Subimage, open Configurations > Outposts, and edit the outpost that uses the identity. If Terraform is replacing this identity, remove create_before_destroy, because two identities can't have the same name.",
		}, "Look for its name in Subimage, in Configurations > Outposts. To import it, edit the outpost that uses it, and copy the client ID.")
		return
	}
	r.fill(&model, *created.JSON201)
	model.OutpostHostname = types.StringValue(outpostHostname(model.OutpostTenantID.ValueString(), model.Name.ValueString()))
	response.Diagnostics.Append(response.State.Set(ctx, model)...)
}

func (r *outpostIdentityResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var model outpostIdentityModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	response.Diagnostics.Append(r.tenant.checkState(model.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, outpostList)...)
	if response.Diagnostics.HasError() {
		return
	}
	found, err := r.tenant.OutpostsGetOutpostIdentityWithResponse(ctx, model.ID.ValueString())
	if err == nil && found.JSON200 == nil {
		err = errOutpostAnswer
	}
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the outpost identity", err.Error())
		return
	}
	r.fill(&model, *found.JSON200)
	if model.OutpostTenantID.IsNull() {
		tenantID, err := r.outpostTenantID(ctx)
		if err != nil {
			response.Diagnostics.AddError("Can't read the outpost settings of the tenant", err.Error())
			return
		}
		model.OutpostTenantID = types.StringValue(tenantID)
		model.OutpostHostname = types.StringValue(outpostHostname(tenantID, model.Name.ValueString()))
	}
	response.Diagnostics.Append(response.State.Set(ctx, model)...)
}

// Update runs only when the spelling of the issuer changes, which Subimage doesn't
// need to know.
func (r *outpostIdentityResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var model outpostIdentityModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	response.Diagnostics.Append(r.tenant.checkState(model.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(response.State.Set(ctx, model)...)
}

func (r *outpostIdentityResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var model outpostIdentityModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	response.Diagnostics.Append(r.tenant.checkState(model.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	// Terraform deletes the outpost first, and Subimage deletes the identity with it.
	if _, err := r.tenant.OutpostsDeleteOutpostIdentityWithResponse(ctx, model.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		response.Diagnostics.AddError("Can't delete the outpost identity", err.Error())
	}
}

func (r *outpostIdentityResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

func (r *outpostIdentityResource) fill(model *outpostIdentityModel, identity api.OutpostIdentity) {
	model.Tenant = types.StringValue(r.tenant.Endpoint())
	model.ID = types.StringValue(identity.Id)
	model.Name = types.StringValue(identity.Name)
	// Subimage saves the issuer as the discovery document spells it, which can differ
	// from the configuration by a trailing slash. An identity never changes, so the
	// spelling that Terraform has stays right.
	if model.Issuer.IsNull() {
		model.Issuer = types.StringValue(identity.Issuer)
	}
	model.Subject = types.StringValue(identity.Subject)
	model.Audience = types.StringValue(identity.Audience)
	model.Tag = types.StringValue(identity.Tag)
}
